"""Streamlit UI for HR operations and executive employee analytics."""

from __future__ import annotations

from datetime import date
import hashlib
import importlib
import inspect
from pathlib import Path
import re
from typing import Any

import altair as alt
import streamlit as st

import src.db_manager as _src_db_manager
from src.db_manager import DatabaseConnection
import src.managers as _src_managers
import src.models as _src_models
from src.managers import (
    AnalyticsManager,
    AuthManager,
    EmployeeManager,
    ProjectManager,
    ReviewManager,
)
from src.models import ADMIN_ROLE, HR_ROLE, VALID_PROJECT_STATUSES, VIEWER_ROLE, UserSession


def _compute_backend_ver() -> str:
    """Hash backend module sources so any code push auto-invalidates cache_resource."""
    hasher = hashlib.sha1()
    root = Path(__file__).resolve().parent / "src"
    for fname in ("db_manager.py", "models.py", "managers.py"):
        fpath = root / fname
        if fpath.exists():
            hasher.update(fpath.read_bytes())
    return hasher.hexdigest()[:12]


_APP_CODE_VER = _compute_backend_ver()
_STRETCH_KW: dict[str, Any] = (
    {"width": "stretch"}
    if "width" in inspect.signature(st.form_submit_button).parameters
    else {"use_container_width": True}
)


st.set_page_config(
    page_title="Employee HR Analytics",
    page_icon="📊",
    layout="wide",
)

st.markdown(
    """
    <style>
    [data-testid="stMetric"] {
        background-color: #161B22;
        border: 1px solid #263042;
        border-radius: 10px;
        padding: 14px 16px;
    }
    [data-testid="stMetricLabel"] {
        color: #94A3B8 !important;
    }
    [data-testid="stMetricValue"] {
        color: #F8FAFC !important;
    }
    [data-testid="stSidebar"] {
        background-color: #161B22;
    }
    .login-title {
        color: #F8FAFC;
        text-align: center;
        margin-bottom: 0.15rem;
    }
    .login-subtitle {
        color: #94A3B8;
        text-align: center;
        margin-bottom: 1.25rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

DEPT_PALETTE = ["#38BDF8", "#34D399", "#F59E0B"]
OVERTIME_PALETTE = ["#38BDF8", "#F87171"]
STATUS_PALETTE = ["#38BDF8", "#34D399", "#F87171", "#A78BFA"]

def _init_auth_state() -> None:
    """Initialize authentication state in Streamlit session state."""
    st.session_state.setdefault("auth_authenticated", False)
    st.session_state.setdefault("auth_user", None)
    st.session_state.setdefault("auth_username", "")
    st.session_state.setdefault("auth_role", "")
    st.session_state.setdefault("auth_display_name", "")


def _current_user() -> UserSession | None:
    """Return the signed-in UserSession if authenticated, else None."""
    user = st.session_state.get("auth_user")
    if st.session_state.get("auth_authenticated", False) and user is not None:
        return user
    return None


def _can_manage_hr() -> bool:
    user = _current_user()
    if user is None:
        return False
    return user.can("onboard_employee") or user.can("manage_projects") or user.can("submit_review")


def _is_admin() -> bool:
    user = _current_user()
    return bool(user is not None and user.can("manage_db"))


def _allowed_hr_tabs() -> list[str]:
    """Return HR operation workflows permitted for the signed-in role."""
    user = _current_user()
    if user is None:
        return []
    tabs: list[str] = []
    if user.can("update_employee"):
        tabs.append("Update Employee")
    if user.can("onboard_employee"):
        tabs.append("Onboard Employee")
    if user.can("manage_projects"):
        tabs.append("Projects & Assignments")
    if user.can("submit_review"):
        tabs.append("Submit Performance Review")
    return tabs


def _clear_transient_ui_state() -> None:
    """Clear per-session form, tab, and status keys when switching accounts."""
    for key in (
        "hr_ops_tab",
        "scd2_flash_msg",
        "scd2_info_msg",
        "onboard_flash_msg",
        "onboard_form_ver",
        "project_flash_msg",
        "project_form_ver",
        "rev_emp_search",
        "assign_emp_search",
        "show_tech_history_ids",
        "_dw_ready",
    ):
        st.session_state.pop(key, None)


def _activate_session(session: UserSession) -> None:
    """Persist an authenticated UserSession cleanly into Streamlit session state."""
    _clear_transient_ui_state()
    st.session_state["auth_authenticated"] = True
    st.session_state["auth_user"] = session
    st.session_state["auth_username"] = session.username
    st.session_state["auth_role"] = session.role_name
    st.session_state["auth_display_name"] = session.display_name


def _sign_in(auth_mgr: AuthManager, username: str, password: str) -> tuple[bool, str]:
    try:
        session = auth_mgr.authenticate(username, password)
    except ValueError as exc:
        return False, str(exc)
    except Exception as exc:
        return False, f"Authentication service temporarily unavailable: {exc}"
    _activate_session(session)
    return True, ""


def _sign_up(
    auth_mgr: AuthManager,
    username: str,
    display_name: str,
    password: str,
    confirm_password: str,
) -> tuple[bool, str]:
    if password != confirm_password:
        return False, "Passwords do not match."
    try:
        session = auth_mgr.register_user(username, display_name, password)
    except ValueError as exc:
        return False, str(exc)
    except Exception as exc:
        return False, f"Account registration unavailable: {exc}"
    _activate_session(session)
    return True, ""


def _sign_out() -> None:
    _clear_transient_ui_state()
    st.session_state["auth_authenticated"] = False
    st.session_state["auth_user"] = None
    st.session_state["auth_username"] = ""
    st.session_state["auth_role"] = ""
    st.session_state["auth_display_name"] = ""


def render_login_gate(auth_mgr: AuthManager) -> None:
    """Render compact Sign In & Sign Up tabs backed by AuthManager."""
    st.markdown(
        '<h1 class="login-title">Enterprise HR Analytics</h1>'
        '<p class="login-subtitle">Sign in or create a read-only viewer account to access the workspace</p>',
        unsafe_allow_html=True,
    )

    left, center, right = st.columns([1, 1.3, 1])
    with center:
        with st.container(border=True):
            signin_tab, signup_tab = st.tabs(["Sign In", "Sign Up"])

            with signin_tab:
                st.subheader("Welcome back")
                if auth_notice := st.session_state.pop("auth_notice", None):
                    st.warning(auth_notice)
                with st.form("login_form", clear_on_submit=False):
                    username = st.text_input("Username", placeholder="admin, hr, or analyst")
                    password = st.text_input("Password", type="password", placeholder="Enter your password")
                    submitted = st.form_submit_button("Sign in", **_STRETCH_KW)
                st.caption("Demo accounts: `admin / admin123`, `hr / hr123`, or `analyst / analyst123`")

                if submitted:
                    ok, err_msg = _sign_in(auth_mgr, username, password)
                    if ok:
                        st.rerun()
                    else:
                        st.error(err_msg)

                st.divider()
                st.caption("Quick demo sign-in")
                admin_col, hr_col, analyst_col = st.columns(3)
                demo_err = ""
                if admin_col.button("Admin / HR Lead", **_STRETCH_KW):
                    ok, demo_err = _sign_in(auth_mgr, "admin", "admin123")
                    if ok:
                        st.rerun()
                if hr_col.button("HR Operations", **_STRETCH_KW):
                    ok, demo_err = _sign_in(auth_mgr, "hr", "hr123")
                    if ok:
                        st.rerun()
                if analyst_col.button("Viewer / Analyst", **_STRETCH_KW):
                    ok, demo_err = _sign_in(auth_mgr, "analyst", "analyst123")
                    if ok:
                        st.rerun()
                if demo_err:
                    st.error(demo_err)

            with signup_tab:
                st.subheader("Create Account")
                st.caption(
                    "Self-registered accounts are assigned Viewer / Analyst (read-only) access. "
                    "Contact an Admin / HR Lead for elevated permissions."
                )
                with st.form("signup_form", clear_on_submit=False):
                    reg_name = st.text_input("Full Name", max_chars=60, placeholder="e.g. Priya Sharma")
                    reg_user = st.text_input(
                        "Username",
                        max_chars=30,
                        placeholder="e.g. priya.sharma",
                        help="3-30 characters starting with a letter (letters, digits, '.', '_', '-').",
                    )
                    reg_pw = st.text_input(
                        "Password",
                        type="password",
                        max_chars=128,
                        placeholder="Minimum 6 characters",
                    )
                    reg_confirm = st.text_input(
                        "Confirm Password",
                        type="password",
                        max_chars=128,
                        placeholder="Re-enter your password",
                    )
                    reg_submitted = st.form_submit_button("Create Account", **_STRETCH_KW)

                if reg_submitted:
                    ok, reg_err = _sign_up(auth_mgr, reg_user, reg_name, reg_pw, reg_confirm)
                    if ok:
                        st.rerun()
                    else:
                        st.error(reg_err)


def _as_str(value: str | None, default: str = "") -> str:
    """Safely narrow optional Streamlit selectbox return values."""
    return value if value is not None else default


def _as_date(value: Any, default: date | None = None) -> date:
    """Safely narrow Streamlit date_input return values to a single date."""
    if isinstance(value, date):
        return value
    if isinstance(value, (tuple, list)) and value and isinstance(value[0], date):
        return value[0]
    return default or date.today()


def style_dark_chart(chart: alt.Chart) -> Any:
    """Style Altair charts for dark mode (pass theme=None to st.altair_chart so this isn't overridden)."""
    return (
        chart.properties(background="#161B22", padding={"left": 12, "right": 12, "top": 12, "bottom": 12})
        .configure_view(stroke="#263042", strokeWidth=1)
        .configure_axis(
            labelColor="#CBD5E1",
            titleColor="#F8FAFC",
            gridColor="#263042",
            domainColor="#334155",
            tickColor="#334155",
            labelFontSize=12,
            titleFontSize=13,
        )
        .configure_legend(
            labelColor="#E2E8F0",
            titleColor="#F8FAFC",
            labelFontSize=12,
            titleFontSize=13,
        )
    )


@st.cache_resource
def get_managers(
    code_ver: str = _APP_CODE_VER,
) -> tuple[AuthManager, EmployeeManager, ProjectManager, ReviewManager, AnalyticsManager]:
    """Instantiate DAL managers backed by the Singleton DatabaseConnection.

    Uses a non-underscored `code_ver` cache key and reloads src.models and
    src.managers once per version so Streamlit Cloud hot-reloads never keep
    stale Manager code cached across git pushes.
    """
    _ = code_ver
    global DatabaseConnection
    importlib.invalidate_caches()
    importlib.reload(_src_db_manager)
    DatabaseConnection = _src_db_manager.DatabaseConnection
    importlib.reload(_src_models)
    importlib.reload(_src_managers)
    st.cache_data.clear()
    return (
        _src_managers.AuthManager(),
        _src_managers.EmployeeManager(),
        _src_managers.ProjectManager(),
        _src_managers.ReviewManager(),
        _src_managers.AnalyticsManager(),
    )


@st.cache_data(ttl=300)
def _cached_departments(_emp_mgr: EmployeeManager) -> list[dict[str, Any]]:
    return _emp_mgr.get_departments()


@st.cache_data(ttl=300)
def _cached_job_roles(_emp_mgr: EmployeeManager) -> list[str]:
    return _emp_mgr.get_job_roles()


@st.cache_data(ttl=300)
def _cached_dept_analytics(
    _analytics_mgr: AnalyticsManager, selected_dept: str
) -> tuple[dict[str, Any], Any, Any, Any]:
    return (
        _analytics_mgr.get_kpi_summary(selected_dept),
        _analytics_mgr.get_yoy_performance_trends(selected_dept),
        _analytics_mgr.get_attrition_risk_analysis(selected_dept),
        _analytics_mgr.get_project_bottleneck_analysis(selected_dept),
    )


@st.cache_data(ttl=300)
def _cached_top_performers(
    _analytics_mgr: AnalyticsManager, selected_dept: str, top_n: int
) -> Any:
    return _analytics_mgr.get_top_performers_by_department(selected_dept, top_n=top_n)


@st.cache_data(ttl=120)
def _cached_employees_with_history(_emp_mgr: EmployeeManager, limit: int = 30) -> list[dict[str, Any]]:
    return _emp_mgr.get_employees_with_history(limit=limit)


@st.cache_data(ttl=120)
def _cached_search_employees(
    _emp_mgr: EmployeeManager, search_term: str, limit: int = 25
) -> list[dict[str, Any]]:
    return _emp_mgr.search_employees(search_term, limit=limit)


@st.cache_data(ttl=120)
def _cached_projects(_proj_mgr: ProjectManager) -> list[dict[str, Any]]:
    return _proj_mgr.get_projects()


@st.cache_data(ttl=120)
def _cached_emp_assignments(_proj_mgr: ProjectManager, employee_id: int) -> dict[int, int]:
    if hasattr(_proj_mgr, "get_employee_assignments"):
        return _proj_mgr.get_employee_assignments(employee_id)
    rows = _proj_mgr.fetch_all(
        "SELECT project_id, allocation_pct FROM hr_oltp.assignments WHERE employee_id = %s",
        (int(employee_id),),
    )
    return {int(r["project_id"]): int(r["allocation_pct"]) for r in rows}


@st.cache_data(ttl=120)
def _cached_next_emp_code(_emp_mgr: EmployeeManager) -> str:
    return _emp_mgr.generate_next_emp_code()


@st.cache_data(ttl=120)
def _cached_next_project_code(_proj_mgr: ProjectManager) -> str:
    return _proj_mgr.generate_next_project_code()


def check_dw_ready(db: DatabaseConnection) -> tuple[bool, str]:
    """Verify database connectivity and readiness."""
    if st.session_state.get("_dw_ready"):
        return True, "System Status: Connected"
    try:
        row = db.fetch_one(
            """
            SELECT COUNT(*) AS cnt
            FROM information_schema.tables
            WHERE table_schema = 'hr_dw' AND table_name = 'Fact_PerformanceReviews'
            """
        )
        if not row or int(row["cnt"]) == 0:
            return False, "Workspace data is not initialized yet. Please contact an administrator."
        st.session_state["_dw_ready"] = True
        return True, "System Status: Connected"
    except Exception as exc:
        if _is_admin():
            return False, str(exc)
        return False, "Service temporarily unavailable. Please contact an administrator."


def render_connection_sidebar(db: DatabaseConnection, auth_mgr: AuthManager) -> bool:
    """Render compact sidebar navigation, session user badge, and Admin settings."""
    st.sidebar.title("HR Analytics")
    role = st.session_state.get("auth_role", "")
    display_name = st.session_state.get("auth_display_name", "")
    st.sidebar.caption(f"{display_name}  |  {role}")
    if st.sidebar.button("Logout", **_STRETCH_KW):
        _sign_out()
        st.rerun()

    st.sidebar.divider()
    is_ready, status_msg = check_dw_ready(db)

    if is_ready:
        st.sidebar.success(status_msg)
    else:
        st.sidebar.error(status_msg)

    if _is_admin():
        cfg = DatabaseConnection._load_config()
        with st.sidebar.expander("Database Connection Settings", expanded=not is_ready):
            host = st.text_input("Host", value=str(cfg.get("host", "localhost")), max_chars=120)
            port = st.number_input(
                "Port", min_value=1, max_value=65535, value=int(cfg.get("port", 3306)), step=1
            )
            user = st.text_input("User", value=str(cfg.get("user", "root")), max_chars=64)
            password = st.text_input("Password", type="password", value="", max_chars=128)
            if st.button("Reconnect Database"):
                if not host.strip() or not user.strip():
                    st.sidebar.error("Host and User are required.")
                elif not re.match(r"^[A-Za-z0-9.\-:]+$", host.strip()):
                    st.sidebar.error(
                        "Invalid Host format. Enter a valid hostname or IP address without spaces."
                    )
                else:
                    st.session_state.pop("_dw_ready", None)
                    st.cache_data.clear()
                    DatabaseConnection.configure(
                        host=host.strip(), port=int(port), user=user.strip(), password=password
                    )
                    st.rerun()

        current_user = _current_user()
        if current_user is not None and current_user.can("manage_users") and is_ready:
            with st.sidebar.expander("User Access Management", expanded=False):
                with st.form("admin_create_user_form", clear_on_submit=True):
                    st.caption("Create User")
                    u_name = st.text_input("New Username", max_chars=30, placeholder="e.g. rohan.hr")
                    u_disp = st.text_input("Full Name", max_chars=60, placeholder="e.g. Rohan Verma")
                    u_pw = st.text_input("Password", type="password", max_chars=128)
                    u_role = _as_str(
                        st.selectbox("Role", [VIEWER_ROLE, HR_ROLE, ADMIN_ROLE]),
                        VIEWER_ROLE,
                    )
                    if st.form_submit_button("Add User", **_STRETCH_KW):
                        try:
                            auth_mgr.create_user_by_admin(
                                u_name, u_disp, u_pw, u_role, actor=current_user
                            )
                            st.success(f"Created user '{u_name.strip().lower()}' ({u_role}).")
                        except Exception as exc:
                            st.error(str(exc))

                try:
                    users = auth_mgr.list_users(actor=current_user)
                except Exception as exc:
                    users = []
                    st.error(str(exc))

                if users:
                    user_map = {
                        f"{u['username']} ({u['role_name']}, {'Active' if int(u['is_active']) == 1 else 'Disabled'})": u
                        for u in users
                    }
                    sel_u_label = _as_str(st.selectbox("Manage Existing User", list(user_map.keys())))
                    sel_u = user_map[sel_u_label]
                    role_choices = [VIEWER_ROLE, HR_ROLE, ADMIN_ROLE]
                    cur_r_idx = (
                        role_choices.index(sel_u["role_name"])
                        if sel_u["role_name"] in role_choices
                        else 0
                    )
                    with st.form("admin_update_user_form"):
                        upd_role = _as_str(
                            st.selectbox("Assign Role", role_choices, index=cur_r_idx),
                            VIEWER_ROLE,
                        )
                        upd_active = st.checkbox(
                            "Account Active", value=bool(int(sel_u["is_active"]))
                        )
                        if st.form_submit_button("Update Access", **_STRETCH_KW):
                            try:
                                auth_mgr.update_user_access(
                                    int(sel_u["user_id"]),
                                    upd_role,
                                    1 if upd_active else 0,
                                    actor=current_user,
                                )
                                st.success(f"Updated access for '{sel_u['username']}'.")
                                st.rerun()
                            except Exception as exc:
                                st.error(str(exc))

    return is_ready


def render_analytics_dashboard(
    emp_mgr: EmployeeManager, analytics_mgr: AnalyticsManager
) -> None:
    """Render the executive HR analytics dashboard."""
    st.header("HR Analytics Dashboard")

    depts = ["All"] + [d["department_name"] for d in _cached_departments(emp_mgr)]
    col_f1, col_f2 = st.columns([1, 3])
    with col_f1:
        selected_dept = _as_str(st.selectbox("Filter by Department", depts), "All")
    with col_f2:
        st.write("")
        top_n = st.slider("Top N Performers per Department", min_value=3, max_value=15, value=5)

    kpis, yoy_df, attr_df, proj_df = _cached_dept_analytics(analytics_mgr, selected_dept)
    top_df = _cached_top_performers(analytics_mgr, selected_dept, top_n)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Total Employees", f"{kpis['total_employees']:,}")
    k2.metric("Performance Reviews", f"{kpis['total_reviews']:,}")
    k3.metric("Avg Performance Score", f"{kpis['avg_performance_score']:.2f} / 5.00")
    k4.metric("Resignation Rate", f"{kpis['attrition_rate']:.2f}%")

    active_emp_count = kpis.get("active_employees", kpis["total_employees"])
    st.caption(
        f"Active workforce: {active_emp_count:,} | "
        f"Employee change history tracked: {kpis['scd_historical_versions']:,} | "
        f"Avg Monthly Income: ${kpis['avg_monthly_income']:,.2f}"
    )

    st.divider()

    # 1. Year-over-Year Performance Trends
    st.subheader("1. Year-over-Year Performance Trends")
    if not yoy_df.empty:
        yoy_df["year_str"] = yoy_df["year"].astype(str)
        yoy_chart = style_dark_chart(
            alt.Chart(yoy_df)
            .mark_line(point=alt.OverlayMarkDef(size=70), strokeWidth=3)
            .encode(
                x=alt.X("year_str:O", title="Review Year", axis=alt.Axis(labelAngle=0)),
                y=alt.Y(
                    "avg_performance_score:Q",
                    title="Avg Performance Score",
                    scale=alt.Scale(zero=False),
                ),
                color=alt.Color(
                    "department_name:N",
                    title="Department",
                    scale=alt.Scale(range=DEPT_PALETTE),
                ),
                tooltip=[
                    "year",
                    "department_name",
                    "avg_performance_score",
                    "yoy_change",
                    "total_reviews",
                ],
            )
            .properties(height=320)
        )
        st.altair_chart(yoy_chart, theme=None, **_STRETCH_KW)
        with st.expander("View Year-over-Year Performance Data"):
            st.dataframe(yoy_df.drop(columns=["year_str"]), **_STRETCH_KW, hide_index=True)
    else:
        st.info("No review trend data available.")

    st.divider()

    # 2. Top-Performing Employees by Department
    st.subheader("2. Top-Performing Employees by Department")
    if not top_df.empty:
        top_chart = style_dark_chart(
            alt.Chart(top_df)
            .mark_bar(cornerRadiusEnd=4)
            .encode(
                x=alt.X("avg_score:Q", title="Avg Performance Score", scale=alt.Scale(domain=[0, 5])),
                y=alt.Y("full_name:N", sort="-x", title="Employee"),
                color=alt.Color(
                    "department_name:N",
                    title="Department",
                    scale=alt.Scale(range=DEPT_PALETTE),
                ),
                tooltip=[
                    "dept_rank",
                    "emp_code",
                    "full_name",
                    "department_name",
                    "job_role",
                    "avg_score",
                    "review_count",
                ],
            )
            .properties(height=340)
        )
        st.altair_chart(top_chart, theme=None, **_STRETCH_KW)
        st.dataframe(top_df, **_STRETCH_KW, hide_index=True)
    else:
        st.info("No top-performer records found.")

    st.divider()

    # 3. Resignation Risk & Project Bottleneck Analysis
    col_left, col_right = st.columns(2)

    with col_left:
        st.subheader("3a. Resignation Risk")
        if not attr_df.empty:
            attr_chart = style_dark_chart(
                alt.Chart(attr_df)
                .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4)
                .encode(
                    x=alt.X("department_name:N", title="Department", axis=alt.Axis(labelAngle=-15)),
                    y=alt.Y("attrition_rate_pct:Q", title="Resignation Rate (%)"),
                    color=alt.Color(
                        "overtime:N",
                        title="Overtime",
                        scale=alt.Scale(domain=["No", "Yes"], range=OVERTIME_PALETTE),
                    ),
                    xOffset="overtime:N",
                    tooltip=[
                        "department_name",
                        "overtime",
                        "headcount",
                        "attrition_count",
                        "attrition_rate_pct",
                        "avg_job_satisfaction",
                    ],
                )
                .properties(height=310)
            )
            st.altair_chart(attr_chart, theme=None, **_STRETCH_KW)
            st.dataframe(attr_df, **_STRETCH_KW, hide_index=True)

    with col_right:
        st.subheader("3b. Project Bottleneck Analysis")
        if not proj_df.empty:
            proj_chart = style_dark_chart(
                alt.Chart(proj_df)
                .mark_circle(size=160, opacity=0.9)
                .encode(
                    x=alt.X(
                        "avg_allocation_pct:Q",
                        title="Avg Allocation (%)",
                        scale=alt.Scale(zero=False),
                    ),
                    y=alt.Y(
                        "avg_performance_score:Q",
                        title="Avg Performance Score",
                        scale=alt.Scale(zero=False),
                    ),
                    color=alt.Color(
                        "status:N",
                        title="Project Status",
                        scale=alt.Scale(
                            domain=["Active", "Completed", "Delayed", "On Hold"],
                            range=STATUS_PALETTE,
                        ),
                    ),
                    tooltip=[
                        "project_code",
                        "project_name",
                        "status",
                        "staff_count",
                        "avg_allocation_pct",
                        "avg_performance_score",
                        "avg_work_life_balance",
                    ],
                )
                .properties(height=310)
            )
            st.altair_chart(proj_chart, theme=None, **_STRETCH_KW)
            st.dataframe(proj_df, **_STRETCH_KW, hide_index=True)


def render_hr_operations(
    emp_mgr: EmployeeManager, proj_mgr: ProjectManager, rev_mgr: ReviewManager
) -> None:
    """Render employee and HR operations forms."""
    if not _can_manage_hr():
        st.warning("Employee and HR write actions require the Admin / HR Lead or HR Operations role.")
        return

    st.header("Employee & HR Operations")
    if not _is_admin():
        st.caption(
            "HR Operations access: employee onboarding, project assignments, and performance reviews. "
            "Employee profile, salary, and status updates require Admin / HR Lead access."
        )

    depts = _cached_departments(emp_mgr)
    dept_name_to_id = {d["department_name"]: d["department_id"] for d in depts}
    dept_names = list(dept_name_to_id.keys())
    roles = _cached_job_roles(emp_mgr)

    tab_options = _allowed_hr_tabs()
    if st.session_state.get("hr_ops_tab") not in tab_options:
        st.session_state["hr_ops_tab"] = tab_options[0]

    # Use stateful horizontal radio instead of st.tabs so st.rerun() preserves the active tab
    # and Streamlit only queries data for the currently selected workflow.
    active_tab = _as_str(
        st.radio(
            "Workflow",
            tab_options,
            horizontal=True,
            key="hr_ops_tab",
            label_visibility="collapsed",
        ),
        tab_options[0],
    )
    st.divider()

    # Tab 1: Update employee attributes (Admin / HR Lead only)
    if active_tab == "Update Employee" and _is_admin():
        st.subheader("Update Department, Role, or Salary")
        st.caption(
            "Important changes are saved as a new employee record while keeping the earlier record "
            "available in the change history."
        )

        col_s1, col_s2 = st.columns([2, 1])
        with col_s1:
            search_q = st.text_input(
                "Search Employee by Code, Name, or Email",
                placeholder="e.g. EMP00001 or John",
                max_chars=80,
            )
        with col_s2:
            show_hist_only = st.checkbox("Show employees with previous updates", value=True)

        # Query only top 25 matches on demand so we never load all 26,000 rows into a dropdown
        selected_emp_id: int | None = None
        if search_q.strip():
            matches = _cached_search_employees(emp_mgr, search_q.strip(), limit=25)
            if matches:
                emp_options = {
                    f"{m['emp_code']} - {m['full_name']} ({m['department_name']}, {m['job_role']})": m["employee_id"]
                    for m in matches
                }
                chosen_label = _as_str(st.selectbox("Matching Employees", list(emp_options.keys())))
                selected_emp_id = emp_options[chosen_label]
            else:
                st.warning("No matching employees found.")
        elif show_hist_only:
            hist_list = _cached_employees_with_history(emp_mgr, limit=30)
            if hist_list:
                emp_options = {
                    f"{h['emp_code']} - {h['full_name']} ({h['version_count']} recorded updates)": h["employee_id"]
                    for h in hist_list
                }
                chosen_label = _as_str(
                    st.selectbox("Employees with Previous Updates", list(emp_options.keys()))
                )
                selected_emp_id = emp_options[chosen_label]
        else:
            recent = _cached_search_employees(emp_mgr, "", limit=25)
            if recent:
                emp_options = {
                    f"{m['emp_code']} - {m['full_name']} ({m['department_name']})": m["employee_id"]
                    for m in recent
                }
                chosen_label = _as_str(st.selectbox("Recent Employees", list(emp_options.keys())))
                selected_emp_id = emp_options[chosen_label]

        if selected_emp_id is not None:
            emp_row = emp_mgr.get_employee_by_id(selected_emp_id)
            if emp_row:
                if int(emp_row["attrition_flag"]) == 1:
                    emp_full_name = (
                        emp_row.get("full_name")
                        or f"{emp_row.get('first_name', '')} {emp_row.get('last_name', '')}".strip()
                    )
                    st.warning(
                        f"{emp_row['emp_code']} ({emp_full_name}) is currently Resigned. "
                        "Salary, role, department, and overtime updates are blocked unless "
                        "Employment Status is changed back to 'Active'."
                    )
                with st.form("scd2_update_form"):
                    c1, c2, c3 = st.columns(3)
                    cur_dept_idx = (
                        dept_names.index(emp_row["department_name"])
                        if emp_row["department_name"] in dept_names
                        else 0
                    )
                    new_dept_name = _as_str(c1.selectbox("Department", dept_names, index=cur_dept_idx))

                    role_list = roles if emp_row["job_role"] in roles else [emp_row["job_role"]] + roles
                    new_role = _as_str(
                        c2.selectbox("Job Role", role_list, index=role_list.index(emp_row["job_role"]))
                    )
                    new_level = c3.number_input(
                        "Job Level (1-5)", min_value=1, max_value=5, value=int(emp_row["job_level"])
                    )

                    c4, c5, c6 = st.columns(3)
                    new_income = c4.number_input(
                        "Monthly Income ($)",
                        min_value=500.0,
                        max_value=1_000_000.0,
                        step=250.0,
                        value=float(emp_row["monthly_income"]),
                    )
                    new_overtime = _as_str(
                        c5.selectbox(
                            "Overtime", ["No", "Yes"], index=0 if emp_row["overtime"] == "No" else 1
                        ),
                        "No",
                    )
                    new_attrition = _as_str(
                        c6.selectbox(
                            "Employment Status",
                            ["Active", "Resigned"],
                            index=int(emp_row["attrition_flag"]),
                        ),
                        "Active",
                    )

                    submitted = st.form_submit_button("Save Employee Update")
                    if submitted:
                        try:
                            target_dept_id = dept_name_to_id[new_dept_name]
                            target_attrition = 1 if new_attrition == "Resigned" else 0
                            scd_changed = (
                                int(emp_row["department_id"]) != int(target_dept_id)
                                or str(emp_row["job_role"]) != str(new_role)
                                or int(emp_row["job_level"]) != int(new_level)
                                or round(float(emp_row["monthly_income"]), 2) != round(float(new_income), 2)
                                or int(emp_row["attrition_flag"]) != int(target_attrition)
                            )
                            overtime_changed = str(emp_row["overtime"]) != str(new_overtime)

                            if int(emp_row["attrition_flag"]) == 1 and target_attrition == 1:
                                raise ValueError(
                                    f"Cannot update profile or salary for resigned employee ({emp_row['emp_code']}). "
                                    "Change Employment Status to 'Active' first if rehiring."
                                )
                            if int(emp_row["attrition_flag"]) == 0 and target_attrition == 1:
                                extra_edited = (
                                    int(emp_row["department_id"]) != int(target_dept_id)
                                    or str(emp_row["job_role"]) != str(new_role)
                                    or int(emp_row["job_level"]) != int(new_level)
                                    or round(float(emp_row["monthly_income"]), 2) != round(float(new_income), 2)
                                    or overtime_changed
                                )
                                if extra_edited:
                                    raise ValueError(
                                        f"Cannot combine salary, role, department, level, or overtime edits with "
                                        f"marking {emp_row['emp_code']} Resigned. Update status separately."
                                    )

                            if not scd_changed and not overtime_changed:
                                st.info(
                                    f"No changes detected for {emp_row['emp_code']} — record not modified "
                                    "(previous update history kept unchanged)."
                                )
                            else:
                                emp_mgr.update_employee_scd2(
                                    employee_id=selected_emp_id,
                                    new_department_id=target_dept_id,
                                    new_job_role=new_role,
                                    new_job_level=int(new_level),
                                    new_monthly_income=float(new_income),
                                    new_overtime=new_overtime,
                                    new_attrition_flag=target_attrition,
                                    actor=_current_user(),
                                )
                                st.cache_data.clear()
                                if scd_changed:
                                    resigned_note = (
                                        " Active project assignments were released."
                                        if int(emp_row["attrition_flag"]) == 0 and target_attrition == 1
                                        else ""
                                    )
                                    st.session_state["scd2_flash_msg"] = (
                                        f"Updated {emp_row['emp_code']} and saved the change in employee history."
                                        f"{resigned_note}"
                                    )
                                else:
                                    st.session_state["scd2_info_msg"] = (
                                        f"Updated Overtime for {emp_row['emp_code']} in place "
                                        "(no employee change-history record was needed)."
                                    )
                                st.rerun()
                        except Exception as exc:
                            st.error(str(exc))

                if flash_msg := st.session_state.pop("scd2_flash_msg", None):
                    st.success(flash_msg)
                if info_msg := st.session_state.pop("scd2_info_msg", None):
                    st.info(info_msg)

                hist_hdr_col, hist_toggle_col = st.columns([3, 1])
                hist_hdr_col.markdown("**Employee Change History**")
                show_tech_ids = hist_toggle_col.checkbox(
                    "Show technical record IDs", value=False, key="show_tech_history_ids"
                )
                scd_df = emp_mgr.get_scd2_history(selected_emp_id)
                if not scd_df.empty:
                    scd_df["Record Status"] = scd_df["is_current"].map(
                        {1: "CURRENT", 0: "PREVIOUS"}
                    )
                    scd_df["Employment Status"] = scd_df["attrition_flag"].map(
                        {0: "Active", 1: "Resigned"}
                    )
                    display_df = scd_df.rename(
                        columns={
                            "emp_code": "Employee Code",
                            "full_name": "Employee Name",
                            "department_name": "Department",
                            "job_role": "Job Role",
                            "job_level": "Job Level",
                            "monthly_income": "Monthly Income ($)",
                            "start_date": "Effective From",
                            "end_date": "Effective To",
                        }
                    )
                    cols_to_show = [
                        "Employee Code",
                        "Employee Name",
                        "Department",
                        "Job Role",
                        "Job Level",
                        "Monthly Income ($)",
                        "Employment Status",
                        "Effective From",
                        "Effective To",
                        "Record Status",
                    ]
                    if show_tech_ids:
                        cols_to_show = ["emp_sk", "emp_nk"] + cols_to_show
                    display_df = display_df[cols_to_show]
                    styled_scd = display_df.style.map(
                        lambda val: (
                            "color: #34D399; font-weight: 600;"
                            if val == "CURRENT"
                            else "color: #FBBF24;"
                        ),
                        subset=["Record Status"],
                    )
                    st.dataframe(styled_scd, **_STRETCH_KW, hide_index=True)
                else:
                    st.dataframe(scd_df, **_STRETCH_KW, hide_index=True)

    # Tab 2: Onboard new employee
    elif active_tab == "Onboard Employee":
        st.subheader("Onboard New Employee")
        if flash_msg := st.session_state.pop("onboard_flash_msg", None):
            st.success(flash_msg)
        default_code = _cached_next_emp_code(emp_mgr)
        onboard_ver = st.session_state.get("onboard_form_ver", 0)
        with st.form(f"onboard_form_{onboard_ver}", clear_on_submit=False):
            c1, c2, c3 = st.columns(3)
            emp_code = c1.text_input(
                "Employee Code",
                value=default_code,
                max_chars=20,
                placeholder="EMP26001",
                help="Format: EMP followed by digits (e.g., EMP26001).",
            )
            first_name = c2.text_input(
                "First Name",
                max_chars=50,
                placeholder="Letters only (e.g., John)",
                help="Letters only (no numbers or special symbols).",
            )
            last_name = c3.text_input(
                "Last Name",
                max_chars=50,
                placeholder="Letters only (e.g., Doe)",
                help="Letters only (no numbers or special symbols).",
            )

            c4, c5, c6 = st.columns(3)
            email = c4.text_input(
                "Email",
                max_chars=120,
                placeholder="name@company.com",
                help="Valid email address (e.g., john.doe@company.com).",
            )
            gender = _as_str(c5.selectbox("Gender", ["Male", "Female", "Other"]), "Male")
            age = c6.number_input("Age", min_value=18, max_value=80, value=28, step=1)

            c7, c8, c9 = st.columns(3)
            edu_field = _as_str(
                c7.selectbox(
                    "Education Field",
                    ["Life Sciences", "Medical", "Marketing", "Technical Degree", "Human Resources", "Other"],
                ),
                "Other",
            )
            hire_dt = _as_date(
                c8.date_input("Hire Date", value=date.today(), min_value=date(1970, 1, 1))
            )
            dept_choice = _as_str(c9.selectbox("Department", dept_names))

            c10, c11, c12, c13 = st.columns(4)
            role_choice = _as_str(c10.selectbox("Job Role", roles))
            level_val = c11.number_input("Job Level", min_value=1, max_value=5, value=2, step=1)
            income_val = c12.number_input(
                "Monthly Income ($)",
                min_value=500.0,
                max_value=1_000_000.0,
                value=5500.0,
                step=250.0,
            )
            ot_val = _as_str(c13.selectbox("Overtime", ["No", "Yes"]), "No")

            if st.form_submit_button("Onboard Employee"):
                try:
                    emp = _src_models.Employee(
                        emp_code=emp_code.strip().upper(),
                        first_name=first_name,
                        last_name=last_name,
                        email=email,
                        gender=gender,
                        age=int(age),
                        education_field=edu_field,
                        hire_date=hire_dt,
                        department_id=dept_name_to_id[dept_choice],
                        job_role=role_choice,
                        job_level=int(level_val),
                        monthly_income=float(income_val),
                        overtime=ot_val,
                    )
                    new_id = emp_mgr.onboard_employee(emp, actor=_current_user())
                    st.cache_data.clear()
                    st.session_state["onboard_form_ver"] = onboard_ver + 1
                    st.session_state["onboard_flash_msg"] = (
                        f"Onboarded {emp.full_name} ({emp.emp_code}, employee record ID={new_id})."
                    )
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

    # Tab 3: Create projects and manage employee allocations
    elif active_tab == "Projects & Assignments":
        col_p1, col_p2 = st.columns(2)

        with col_p1:
            st.subheader("Create Project")
            if flash_msg := st.session_state.pop("project_flash_msg", None):
                st.success(flash_msg)
            next_pcode = _cached_next_project_code(proj_mgr)
            proj_ver = st.session_state.get("project_form_ver", 0)
            with st.form(f"create_project_form_{proj_ver}", clear_on_submit=False):
                p_code = st.text_input(
                    "Project Code",
                    value=next_pcode,
                    max_chars=20,
                    placeholder="PRJ-ENT-019",
                    help="Uppercase code starting with PRJ- (e.g., PRJ-ENT-019).",
                )
                p_name = st.text_input(
                    "Project Name",
                    max_chars=100,
                    placeholder="e.g., Cloud HR Migration",
                    help="3-100 characters containing letters (not numbers only).",
                )
                p_dept = _as_str(st.selectbox("Owning Department", dept_names, key="proj_dept"))
                p_start = _as_date(
                    st.date_input("Start Date", value=date.today(), min_value=date(2000, 1, 1))
                )
                p_end = _as_date(
                    st.date_input(
                        "Target End Date",
                        value=date(date.today().year + 1, 6, 30),
                        min_value=date(2000, 1, 1),
                    )
                )
                p_status = _as_str(st.selectbox("Status", list(VALID_PROJECT_STATUSES)), "Active")

                if st.form_submit_button("Create Project"):
                    try:
                        proj = _src_models.Project(
                            project_code=p_code.strip().upper(),
                            project_name=p_name,
                            department_id=dept_name_to_id[p_dept],
                            start_date=p_start,
                            end_date=p_end,
                            status=p_status,
                        )
                        pid = proj_mgr.create_project(proj, actor=_current_user())
                        st.cache_data.clear()
                        st.session_state["project_form_ver"] = proj_ver + 1
                        st.session_state["project_flash_msg"] = (
                            f"Created project {proj.project_name} (project ID={pid})."
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(str(exc))

        with col_p2:
            st.subheader("Assign Employee to Project")
            assign_search = st.text_input(
                "Filter Employee (Code/Name)",
                key="assign_emp_search",
                max_chars=80,
                placeholder="e.g., EMP00001 or John",
            )
            emp_matches = _cached_search_employees(emp_mgr, assign_search.strip(), limit=25)
            projects = _cached_projects(proj_mgr)

            if emp_matches and projects:
                emp_by_id = {m["employee_id"]: m for m in emp_matches}
                proj_by_id = {p["project_id"]: p for p in projects}
                with st.form("assign_form"):
                    emp_map = {
                        f"{m['emp_code']} - {m['full_name']} ({'Resigned' if int(m['attrition_flag']) == 1 else 'Active'})": m[
                            "employee_id"
                        ]
                        for m in emp_matches
                    }
                    proj_map = {
                        (
                            f"{p['project_code']} - {p['project_name']} "
                            f"({'Expired: ' + str(p['end_date']) if p['status'] not in ('Completed', 'On Hold') and p.get('end_date') and p['end_date'] < date.today() else p['status']})"
                        ): p["project_id"]
                        for p in projects
                    }
                    sel_emp = _as_str(st.selectbox("Employee", list(emp_map.keys())))
                    sel_proj = _as_str(st.selectbox("Project", list(proj_map.keys())))
                    role_on_proj = st.text_input(
                        "Role on Project",
                        value="Lead Contributor",
                        max_chars=60,
                        help="Letters only (2-60 characters, no numbers).",
                    )
                    alloc = st.slider("Allocation %", min_value=10, max_value=100, value=50, step=5)
                    assign_dt = _as_date(
                        st.date_input("Assigned Date", value=date.today(), min_value=date(2000, 1, 1))
                    )

                    if st.form_submit_button("Assign to Project"):
                        try:
                            target_emp = emp_by_id[emp_map[sel_emp]]
                            target_proj = proj_by_id[proj_map[sel_proj]]
                            if int(target_emp.get("attrition_flag") or 0) == 1:
                                raise ValueError(
                                    f"Cannot assign resigned/attrited employee ({target_emp['emp_code']}) to a project."
                                )
                            if target_proj["status"] in ("Completed", "On Hold"):
                                raise ValueError(
                                    f"Cannot assign an employee to a completed or expired/on-hold project "
                                    f"('{target_proj['project_code']}', status: {target_proj['status']})."
                                )
                            proj_end = target_proj.get("end_date")
                            if proj_end is not None and (proj_end < date.today() or assign_dt > proj_end):
                                raise ValueError(
                                    f"Cannot assign an employee to a completed or expired project "
                                    f"('{target_proj['project_code']}' ended on {proj_end})."
                                )
                            emp_hire = target_emp.get("hire_date")
                            if emp_hire is not None and assign_dt < emp_hire:
                                raise ValueError(
                                    f"Assigned date ({assign_dt}) cannot be earlier than employee hire date ({emp_hire})."
                                )
                            proj_start = target_proj.get("start_date")
                            if proj_start is not None and assign_dt < proj_start:
                                raise ValueError(
                                    f"Assigned date ({assign_dt}) cannot be earlier than project start date ({proj_start})."
                                )

                            proj_mgr.assign_employee(
                                employee_id=emp_map[sel_emp],
                                project_id=proj_map[sel_proj],
                                role_on_project=role_on_proj,
                                allocation_pct=int(alloc),
                                assigned_date=assign_dt,
                                actor=_current_user(),
                            )
                            st.cache_data.clear()
                            st.success("Project assignment saved.")
                        except Exception as exc:
                            st.error(str(exc))
            elif not emp_matches:
                st.warning("No matching employees found.")
            else:
                st.warning("No projects available yet. Create a project first.")

    # Tab 4: Submit performance review
    elif active_tab == "Submit Performance Review":
        st.subheader("Submit Performance Review")
        rev_search = st.text_input(
            "Find Employee (Code/Name)",
            key="rev_emp_search",
            max_chars=80,
            placeholder="e.g., EMP00001 or John",
        )
        rev_matches = _cached_search_employees(emp_mgr, rev_search.strip(), limit=25)
        projects = _cached_projects(proj_mgr)

        if rev_matches and projects:
            rev_emp_by_id = {m["employee_id"]: m for m in rev_matches}
            emp_map = {
                (
                    f"{m['emp_code']} - {m['full_name']} ({m['department_name']}, "
                    f"{'Resigned' if int(m['attrition_flag']) == 1 else 'Active'})"
                ): m["employee_id"]
                for m in rev_matches
            }
            sel_emp = _as_str(st.selectbox("Employee", list(emp_map.keys()), key="rev_emp_select"))
            target_rev_emp_id = emp_map[sel_emp]
            target_rev_emp = rev_emp_by_id[target_rev_emp_id]
            assigned_map = _cached_emp_assignments(proj_mgr, target_rev_emp_id)

            if int(target_rev_emp.get("attrition_flag") or 0) == 1:
                st.warning(
                    f"{target_rev_emp['emp_code']} ({target_rev_emp['full_name']}) is Resigned. "
                    "New performance reviews cannot be submitted for resigned employees."
                )
            elif not assigned_map:
                st.info(
                    f"{target_rev_emp['emp_code']} has no project assignments yet. "
                    "Assign them in 'Projects & Assignments' before submitting a review."
                )

            ordered_projects = sorted(
                projects,
                key=lambda p: (0 if p["project_id"] in assigned_map else 1, -int(p["project_id"])),
            )
            proj_map = {
                (
                    f"{p['project_code']} - {p['project_name']} "
                    f"(Assigned: {assigned_map[p['project_id']]}%, {p['status']})"
                    if p["project_id"] in assigned_map
                    else f"{p['project_code']} - {p['project_name']} (Not Assigned, {p['status']})"
                ): p["project_id"]
                for p in ordered_projects
            }

            with st.form("review_form", clear_on_submit=True):
                c1, c2 = st.columns(2)
                sel_proj = _as_str(c1.selectbox("Project", list(proj_map.keys())))
                rev_dt = _as_date(
                    c2.date_input(
                        "Review Date",
                        value=date.today(),
                        min_value=date(2000, 1, 1),
                        max_value=date.today(),
                    )
                )

                c4, c5, c6 = st.columns(3)
                perf_score = c4.slider("Performance Score", 1.0, 5.0, 4.0, 0.1)
                job_sat = c5.slider("Job Satisfaction (1-4)", 1, 4, 3)
                wlb = c6.slider("Work-Life Balance (1-4)", 1, 4, 3)

                notes = st.text_input(
                    "Reviewer Notes",
                    value="Quarterly performance evaluation",
                    max_chars=255,
                    help="3-255 characters of descriptive review text.",
                )

                if st.form_submit_button("Submit Review"):
                    try:
                        selected_pid = proj_map[sel_proj]
                        selected_proj = next(
                            (p for p in projects if p["project_id"] == selected_pid),
                            None,
                        )
                        selected_pcode = (
                            str(selected_proj["project_code"])
                            if selected_proj is not None
                            else str(selected_pid)
                        )
                        if int(target_rev_emp.get("attrition_flag") or 0) == 1:
                            raise ValueError(
                                f"Cannot submit a new review for resigned/attrited employee ({target_rev_emp['emp_code']})."
                            )
                        if selected_pid not in assigned_map:
                            raise ValueError(
                                f"Cannot submit review: {target_rev_emp['emp_code']} is not assigned to {selected_pcode}. "
                                "Assign them in 'Projects & Assignments' first."
                            )
                        if rev_dt > date.today():
                            raise ValueError(
                                f"Review date ({rev_dt}) cannot be in the future."
                            )
                        rev_hire = target_rev_emp.get("hire_date")
                        if rev_hire is not None and rev_dt < rev_hire:
                            raise ValueError(
                                f"Review date ({rev_dt}) cannot be earlier than hire date ({rev_hire})."
                            )
                        proj_start = selected_proj.get("start_date") if selected_proj else None
                        if proj_start is not None and rev_dt < proj_start:
                            raise ValueError(
                                f"Review date ({rev_dt}) cannot be earlier than project start date ({proj_start})."
                            )
                        rev = _src_models.Review(
                            employee_id=target_rev_emp_id,
                            project_id=selected_pid,
                            review_date=rev_dt,
                            performance_score=float(perf_score),
                            job_satisfaction=int(job_sat),
                            work_life_balance=int(wlb),
                            reviewer_notes=notes,
                        )
                        rid = rev_mgr.submit_review(rev, actor=_current_user())
                        st.cache_data.clear()
                        st.success(
                            f"Review ID={rid} ({rev.performance_tier()}) saved and added to the analytics."
                        )
                    except Exception as exc:
                        st.error(str(exc))
        elif not rev_matches:
            st.warning("No matching employees found.")
        else:
            st.warning("No projects available yet. Create a project first.")


def main() -> None:
    _init_auth_state()
    auth_mgr, emp_mgr, proj_mgr, rev_mgr, analytics_mgr = get_managers()
    if not hasattr(auth_mgr, "register_user") or not hasattr(auth_mgr, "refresh_session"):
        get_managers.clear()
        auth_mgr, emp_mgr, proj_mgr, rev_mgr, analytics_mgr = get_managers()
    curr_user = _current_user()
    if curr_user is None:
        render_login_gate(auth_mgr)
        st.stop()

    try:
        refreshed_user = auth_mgr.refresh_session(curr_user)
    except Exception:
        refreshed_user = curr_user

    if refreshed_user is None:
        _sign_out()
        st.session_state["auth_notice"] = (
            "Your session ended because your account was disabled or removed."
        )
        render_login_gate(auth_mgr)
        st.stop()
    if refreshed_user != curr_user:
        st.session_state["auth_user"] = refreshed_user
        st.session_state["auth_role"] = refreshed_user.role_name
        st.session_state["auth_display_name"] = refreshed_user.display_name
        st.session_state.pop("hr_ops_tab", None)

    is_ready = render_connection_sidebar(emp_mgr, auth_mgr)

    if _can_manage_hr():
        page_options = ["Analytics Dashboard", "Employee & HR Operations"]
    else:
        page_options = ["Analytics Dashboard"]

    page = st.sidebar.radio("Navigation", page_options)

    if not _can_manage_hr():
        st.sidebar.info("Read-only access: employee write actions are disabled.")

    if not is_ready:
        st.title("Enterprise Employee Analytics")
        if _is_admin():
            st.warning(
                "Database is not ready yet. Ensure MySQL 8.0 is running, configure `.env` "
                "(or enter credentials in the sidebar), and initialize the database schemas."
            )
        else:
            st.warning(
                "The HR analytics workspace is temporarily unavailable. Please contact an administrator."
            )
        return

    if page == "Analytics Dashboard":
        render_analytics_dashboard(emp_mgr, analytics_mgr)
    else:
        render_hr_operations(emp_mgr, proj_mgr, rev_mgr)


if __name__ == "__main__":
    main()
