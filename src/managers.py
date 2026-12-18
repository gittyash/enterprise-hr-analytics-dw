"""Data Access Layer (DAL) managers.

All manager classes inherit directly from DatabaseConnection so they reuse the
same Singleton pool, query helpers, and try-except transaction handling.
"""

from __future__ import annotations

from datetime import date
import hashlib
import hmac
import re
import secrets
from typing import Any

import pandas as pd

from src.db_manager import DatabaseConnection
from src.models import ADMIN_ROLE, HR_ROLE, VIEWER_ROLE, Employee, Project, Review, UserSession


def _require_permission(actor: UserSession | None, permission: str) -> None:
    """Enforce role-based permissions whenever an authenticated session is provided."""
    if actor is not None and not actor.can(permission):
        raise PermissionError(
            f"Access denied: role '{actor.role_name}' does not have permission '{permission}'."
        )


class AuthManager(DatabaseConnection):
    """Handles lightweight DB-backed RBAC authentication and salted password hashing."""

    _rbac_ready: bool = False
    _DEFAULT_USERS: tuple[tuple[str, str, str, str], ...] = (
        ("admin", "admin123", "HR Administrator", ADMIN_ROLE),
        ("hr", "hr123", "HR Operations User", HR_ROLE),
        ("analyst", "analyst123", "Data Analyst", VIEWER_ROLE),
    )

    @staticmethod
    def hash_password(password: str, salt_hex: str | None = None) -> str:
        """Hash password using PBKDF2-HMAC-SHA256 with a per-user random salt."""
        salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
        return f"pbkdf2_sha256$120000${salt.hex()}${digest.hex()}"

    @staticmethod
    def verify_password(password: str, stored_hash: str) -> bool:
        """Verify plaintext password against stored PBKDF2-HMAC-SHA256 digest."""
        try:
            algo, iter_str, salt_hex, expected_hex = stored_hash.split("$", 3)
            if algo != "pbkdf2_sha256":
                return False
            digest = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iter_str)
            )
            return hmac.compare_digest(digest.hex(), expected_hex)
        except Exception:
            return False

    def ensure_rbac_tables(self) -> None:
        """Create hr_oltp.roles / app_users and seed default accounts if missing."""
        if AuthManager._rbac_ready:
            return
        with self._lock:
            if AuthManager._rbac_ready:
                return
            try:
                cnt_row = self.fetch_one("SELECT COUNT(*) AS cnt FROM hr_oltp.app_users")
                if cnt_row and int(cnt_row["cnt"] or 0) >= len(self._DEFAULT_USERS):
                    AuthManager._rbac_ready = True
                    return
            except Exception:
                pass
            self.execute_query(
                """
                CREATE TABLE IF NOT EXISTS hr_oltp.roles (
                    role_id INT AUTO_INCREMENT PRIMARY KEY,
                    role_name VARCHAR(40) NOT NULL UNIQUE,
                    description VARCHAR(255) NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
            self.execute_query(
                """
                CREATE TABLE IF NOT EXISTS hr_oltp.app_users (
                    user_id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(50) NOT NULL UNIQUE,
                    display_name VARCHAR(100) NOT NULL,
                    password_hash VARCHAR(255) NOT NULL,
                    role_id INT NOT NULL,
                    is_active TINYINT(1) NOT NULL DEFAULT 1,
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_login_at DATETIME NULL,
                    CONSTRAINT fk_app_users_role
                        FOREIGN KEY (role_id) REFERENCES hr_oltp.roles(role_id)
                        ON UPDATE CASCADE ON DELETE RESTRICT
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
            role_rows = [
                (
                    ADMIN_ROLE,
                    "Full access to analytics, employee profile updates, onboarding, projects, reviews, and DB settings",
                ),
                (
                    HR_ROLE,
                    "Access to analytics, employee onboarding, project assignments, and performance reviews",
                ),
                (
                    VIEWER_ROLE,
                    "Read-only access to the executive HR analytics dashboard",
                ),
            ]
            for r_name, r_desc in role_rows:
                self.execute_query(
                    "INSERT IGNORE INTO hr_oltp.roles (role_name, description) VALUES (%s, %s)",
                    (r_name, r_desc),
                )
            for uname, raw_pw, dname, r_name in self._DEFAULT_USERS:
                self.execute_query(
                    """
                    INSERT IGNORE INTO hr_oltp.app_users (username, display_name, password_hash, role_id)
                    SELECT %s, %s, %s, role_id
                    FROM hr_oltp.roles
                    WHERE role_name = %s
                    """,
                    (uname, dname, self.hash_password(raw_pw), r_name),
                )
            AuthManager._rbac_ready = True

    def authenticate(self, username: str, password: str) -> UserSession:
        """Validate credentials against hr_oltp.app_users and return UserSession."""
        clean_user = username.strip().lower()
        if not clean_user or not password:
            raise ValueError("Username and password are required.")
        self.ensure_rbac_tables()
        row = self.fetch_one(
            """
            SELECT
                u.user_id,
                u.username,
                u.display_name,
                u.password_hash,
                u.is_active,
                r.role_name
            FROM hr_oltp.app_users u
            JOIN hr_oltp.roles r ON u.role_id = r.role_id
            WHERE LOWER(u.username) = %s
            LIMIT 1
            """,
            (clean_user,),
        )
        if (
            not row
            or int(row["is_active"] or 0) != 1
            or not self.verify_password(password, str(row["password_hash"]))
        ):
            raise ValueError("Invalid username or password.")

        self.execute_query(
            "UPDATE hr_oltp.app_users SET last_login_at = NOW() WHERE user_id = %s",
            (int(row["user_id"]),),
        )
        return UserSession(
            user_id=int(row["user_id"]),
            username=str(row["username"]),
            display_name=str(row["display_name"]),
            role_name=str(row["role_name"]),
        )

    @staticmethod
    def _validate_account_fields(username: str, display_name: str, password: str) -> tuple[str, str]:
        """Validate username, display name, and password rules for account creation."""
        clean_user = username.strip().lower()
        clean_name = display_name.strip()
        if not re.match(r"^[a-z][a-z0-9_.-]{2,29}$", clean_user):
            raise ValueError(
                "Username must be 3-30 characters, start with a letter, and contain only lowercase letters, digits, '.', '_', or '-'."
            )
        if not re.match(r"^[A-Za-z][A-Za-z\s'\-\.]{1,59}$", clean_name):
            raise ValueError(
                "Full Name must be 2-60 characters and contain letters only."
            )
        if not password or len(password.strip()) < 6 or len(password) > 128:
            raise ValueError("Password must be between 6 and 128 non-blank characters.")
        return clean_user, clean_name

    def refresh_session(self, session: UserSession) -> UserSession | None:
        """Re-check active flag and live role from hr_oltp.app_users."""
        row = self.fetch_one(
            """
            SELECT u.user_id, u.username, u.display_name, u.is_active, r.role_name
            FROM hr_oltp.app_users u
            JOIN hr_oltp.roles r ON u.role_id = r.role_id
            WHERE u.user_id = %s
            LIMIT 1
            """,
            (int(session.user_id),),
        )
        if not row or int(row["is_active"] or 0) != 1:
            return None
        return UserSession(
            user_id=int(row["user_id"]),
            username=str(row["username"]),
            display_name=str(row["display_name"]),
            role_name=str(row["role_name"]),
        )

    def _create_user_row(self, username: str, display_name: str, password: str, role_name: str) -> int:
        """Insert a new user into hr_oltp.app_users with PBKDF2 password hash."""
        clean_user, clean_name = self._validate_account_fields(username, display_name, password)
        if role_name not in (ADMIN_ROLE, HR_ROLE, VIEWER_ROLE):
            raise ValueError(f"Invalid role '{role_name}'.")
        self.ensure_rbac_tables()
        existing = self.fetch_one(
            "SELECT user_id FROM hr_oltp.app_users WHERE LOWER(username) = %s LIMIT 1",
            (clean_user,),
        )
        if existing:
            raise ValueError(f"Username '{clean_user}' is already taken.")
        role_row = self.fetch_one(
            "SELECT role_id FROM hr_oltp.roles WHERE role_name = %s LIMIT 1",
            (role_name,),
        )
        if not role_row:
            raise RuntimeError(f"Role '{role_name}' not found in hr_oltp.roles.")
        try:
            return self.insert_and_get_id(
                """
                INSERT INTO hr_oltp.app_users (username, display_name, password_hash, role_id, is_active)
                VALUES (%s, %s, %s, %s, 1)
                """,
                (clean_user, clean_name, self.hash_password(password), int(role_row["role_id"])),
            )
        except Exception as exc:
            if "1062" in str(exc) or "duplicate entry" in str(exc).lower():
                raise ValueError(f"Username '{clean_user}' is already taken.") from exc
            raise

    def register_user(self, username: str, display_name: str, password: str) -> UserSession:
        """Self-signup: always creates a read-only Viewer / Analyst account."""
        new_id = self._create_user_row(username, display_name, password, VIEWER_ROLE)
        clean_user = username.strip().lower()
        return UserSession(
            user_id=new_id,
            username=clean_user,
            display_name=display_name.strip(),
            role_name=VIEWER_ROLE,
        )

    def list_users(self, actor: UserSession | None = None) -> list[dict[str, Any]]:
        """List registered accounts without password hashes (Admin only)."""
        _require_permission(actor, "manage_users")
        self.ensure_rbac_tables()
        return self.fetch_all(
            """
            SELECT
                u.user_id,
                u.username,
                u.display_name,
                r.role_name,
                u.is_active,
                u.last_login_at
            FROM hr_oltp.app_users u
            JOIN hr_oltp.roles r ON u.role_id = r.role_id
            ORDER BY u.user_id ASC
            """
        )

    def create_user_by_admin(
        self,
        username: str,
        display_name: str,
        password: str,
        role_name: str,
        actor: UserSession | None = None,
    ) -> int:
        """Create a user with an Admin-assigned role."""
        _require_permission(actor, "manage_users")
        return self._create_user_row(username, display_name, password, role_name)

    def update_user_access(
        self,
        user_id: int,
        role_name: str,
        is_active: int,
        actor: UserSession | None = None,
    ) -> None:
        """Update an existing user's role or active status (Admin only)."""
        _require_permission(actor, "manage_users")
        if role_name not in (ADMIN_ROLE, HR_ROLE, VIEWER_ROLE):
            raise ValueError(f"Invalid role '{role_name}'.")
        if int(is_active) not in (0, 1):
            raise ValueError("Active status must be 0 or 1.")
        if actor is not None and int(user_id) == actor.user_id and (
            int(is_active) == 0 or role_name != ADMIN_ROLE
        ):
            raise ValueError("You cannot deactivate or demote your own active Admin account.")
        self.ensure_rbac_tables()
        role_row = self.fetch_one(
            "SELECT role_id FROM hr_oltp.roles WHERE role_name = %s LIMIT 1",
            (role_name,),
        )
        if not role_row:
            raise RuntimeError(f"Role '{role_name}' not found.")
        self.execute_query(
            "UPDATE hr_oltp.app_users SET role_id = %s, is_active = %s WHERE user_id = %s",
            (int(role_row["role_id"]), int(is_active), int(user_id)),
        )


class EmployeeManager(DatabaseConnection):
    """Handles OLTP employee CRUD and Data Warehouse SCD Type 2 operations."""

    def get_departments(self) -> list[dict[str, Any]]:
        """Return all departments from OLTP."""
        try:
            query = """
                SELECT department_id, department_name, location, budget
                FROM hr_oltp.departments
                ORDER BY department_name
            """
            return self.fetch_all(query)
        except Exception as exc:
            raise RuntimeError(f"Failed to load departments: {exc}") from exc

    def get_job_roles(self) -> list[str]:
        """Return distinct job roles currently present in OLTP."""
        try:
            rows = self.fetch_all(
                "SELECT DISTINCT job_role FROM hr_oltp.employees ORDER BY job_role"
            )
            roles = [r["job_role"] for r in rows]
            return roles or [
                "Research Scientist",
                "Laboratory Technician",
                "Sales Executive",
                "Sales Representative",
                "Healthcare Representative",
                "Manufacturing Director",
                "Research Director",
                "Human Resources",
                "Manager",
            ]
        except Exception as exc:
            raise RuntimeError(f"Failed to fetch job roles: {exc}") from exc

    def generate_next_emp_code(self) -> str:
        """Generate the next sequential employee code (e.g. EMP26001)."""
        try:
            row = self.fetch_one("SELECT COALESCE(MAX(employee_id), 0) + 1 AS next_id FROM hr_oltp.employees")
            next_id = int(row["next_id"]) if row else 1
            return f"EMP{next_id:05d}"
        except Exception as exc:
            raise RuntimeError(f"Failed to generate employee code: {exc}") from exc

    def search_employees(self, search_term: str = "", limit: int = 100) -> list[dict[str, Any]]:
        """Search employees in OLTP with department info."""
        try:
            term = search_term.strip()
            base_select = """
                SELECT
                    e.employee_id,
                    e.emp_code,
                    CONCAT(e.first_name, ' ', e.last_name) AS full_name,
                    e.first_name,
                    e.last_name,
                    e.email,
                    e.department_id,
                    d.department_name,
                    e.job_role,
                    e.job_level,
                    e.monthly_income,
                    e.overtime,
                    e.attrition_flag,
                    e.hire_date
                FROM hr_oltp.employees e
                JOIN hr_oltp.departments d ON e.department_id = d.department_id
            """
            # Separate fast PK-ordered path when no search term is typed
            if not term:
                query = f"{base_select} ORDER BY e.employee_id DESC LIMIT %s"
                return self.fetch_all(query, (int(limit),))

            like = f"%{term}%"
            query = f"""
                {base_select}
                WHERE e.emp_code LIKE %s
                   OR CONCAT(e.first_name, ' ', e.last_name) LIKE %s
                   OR e.email LIKE %s
                ORDER BY e.employee_id DESC
                LIMIT %s
            """
            return self.fetch_all(query, (like, like, like, int(limit)))
        except Exception as exc:
            raise RuntimeError(f"Failed to search employees: {exc}") from exc

    def get_employee_by_id(self, employee_id: int) -> dict[str, Any] | None:
        """Fetch a single employee's current OLTP details."""
        try:
            query = """
                SELECT
                    e.*,
                    d.department_name
                FROM hr_oltp.employees e
                JOIN hr_oltp.departments d ON e.department_id = d.department_id
                WHERE e.employee_id = %s
            """
            return self.fetch_one(query, (int(employee_id),))
        except Exception as exc:
            raise RuntimeError(f"Failed to fetch employee {employee_id}: {exc}") from exc

    def onboard_employee(self, emp: Employee, actor: UserSession | None = None) -> int:
        """Onboard a new employee to OLTP and create initial SCD Type 2 row in DW."""
        _require_permission(actor, "onboard_employee")
        emp.validate()
        try:
            args = (
                emp.emp_code.strip(),
                emp.first_name.strip(),
                emp.last_name.strip(),
                emp.email.strip(),
                emp.gender,
                int(emp.age),
                emp.education_field,
                emp.hire_date,
                int(emp.department_id),
                emp.job_role,
                int(emp.job_level),
                float(emp.monthly_income),
                emp.overtime,
                0,
            )
            result = self.call_procedure("hr_dw.sp_onboard_employee", args)
            new_emp_id = int(result[-1])
            emp.employee_id = new_emp_id
            return new_emp_id
        except Exception as exc:
            msg = str(exc)
            lower = msg.lower()
            if "1062" in msg or "duplicate entry" in lower:
                if "email" in lower:
                    raise ValueError(
                        f"Email '{emp.email.strip()}' is already registered to another employee."
                    ) from exc
                raise ValueError(
                    f"Employee Code '{emp.emp_code.strip()}' already exists."
                ) from exc
            raise RuntimeError(f"Failed to onboard employee: {exc}") from exc

    def update_employee_scd2(
        self,
        employee_id: int,
        new_department_id: int,
        new_job_role: str,
        new_job_level: int,
        new_monthly_income: float,
        new_overtime: str = "No",
        new_attrition_flag: int = 0,
        actor: UserSession | None = None,
    ) -> None:
        """Update OLTP employee and trigger SCD Type 2 versioning in hr_dw.Dim_Employee."""
        _require_permission(actor, "update_employee")
        # Business validation before hitting MySQL; the stored procedure handles the transaction
        if float(new_monthly_income) < 500 or float(new_monthly_income) > 1_000_000:
            raise ValueError("Monthly income must be between $500 and $1,000,000.")
        if not (1 <= int(new_job_level) <= 5):
            raise ValueError("Job level must be between 1 and 5.")
        if new_overtime not in ("Yes", "No"):
            raise ValueError("Overtime must be 'Yes' or 'No'.")
        if int(new_attrition_flag) not in (0, 1):
            raise ValueError("Attrition flag must be 0 (Active) or 1 (Attrited).")
        try:
            curr = self.fetch_one(
                """
                SELECT emp_code, department_id, job_role, job_level, monthly_income, overtime, attrition_flag
                FROM hr_oltp.employees
                WHERE employee_id = %s
                """,
                (int(employee_id),),
            )
            if not curr:
                raise ValueError(f"Employee ID {employee_id} does not exist.")
            curr_attrition = int(curr["attrition_flag"] or 0)
            if curr_attrition == 1 and int(new_attrition_flag) == 1:
                raise ValueError(
                    f"Cannot update profile or salary for resigned employee ({curr['emp_code']}). "
                    "Set Employment Status to 'Active' first if rehiring."
                )
            if curr_attrition == 0 and int(new_attrition_flag) == 1:
                other_changed = (
                    int(curr["department_id"]) != int(new_department_id)
                    or str(curr["job_role"]) != new_job_role.strip()
                    or int(curr["job_level"]) != int(new_job_level)
                    or round(float(curr["monthly_income"]), 2) != round(float(new_monthly_income), 2)
                    or str(curr["overtime"]) != new_overtime
                )
                if other_changed:
                    raise ValueError(
                        f"Cannot combine salary, role, department, level, or overtime edits with marking "
                        f"{curr['emp_code']} Resigned. Update status to Resigned separately."
                    )

            args = (
                int(employee_id),
                int(new_department_id),
                new_job_role.strip(),
                int(new_job_level),
                float(new_monthly_income),
                new_overtime,
                int(new_attrition_flag),
            )
            self.call_procedure("hr_dw.sp_update_employee_scd2", args)

            if curr_attrition == 0 and int(new_attrition_flag) == 1:
                self.execute_query(
                    """
                    DELETE a
                    FROM hr_oltp.assignments a
                    JOIN hr_oltp.projects p ON a.project_id = p.project_id
                    WHERE a.employee_id = %s
                      AND p.status IN ('Active', 'Delayed')
                    """,
                    (int(employee_id),),
                )
        except (PermissionError, ValueError):
            raise
        except Exception as exc:
            raise RuntimeError(f"Failed to execute SCD Type 2 update: {exc}") from exc

    def get_scd2_history(self, employee_id: int) -> pd.DataFrame:
        """Return full SCD Type 2 version history for an employee from Dim_Employee."""
        try:
            query = """
                SELECT
                    emp_sk,
                    emp_nk,
                    emp_code,
                    full_name,
                    department_name,
                    job_role,
                    job_level,
                    monthly_income,
                    attrition_flag,
                    start_date,
                    end_date,
                    is_current
                FROM hr_dw.Dim_Employee
                WHERE emp_nk = %s
                ORDER BY start_date ASC, emp_sk ASC
            """
            return self.fetch_dataframe(query, (int(employee_id),))
        except Exception as exc:
            raise RuntimeError(f"Failed to fetch SCD2 history: {exc}") from exc

    def get_employees_with_history(self, limit: int = 50) -> list[dict[str, Any]]:
        """List employees who have multiple SCD Type 2 versions for easy inspection."""
        try:
            query = """
                SELECT
                    de.emp_nk AS employee_id,
                    MAX(de.emp_code) AS emp_code,
                    MAX(de.full_name) AS full_name,
                    COUNT(*) AS version_count
                FROM hr_dw.Dim_Employee de
                GROUP BY de.emp_nk
                HAVING COUNT(*) > 1
                ORDER BY version_count DESC, employee_id DESC
                LIMIT %s
            """
            return self.fetch_all(query, (int(limit),))
        except Exception as exc:
            raise RuntimeError(f"Failed to fetch employees with SCD2 history: {exc}") from exc


class ProjectManager(DatabaseConnection):
    """Handles OLTP projects and employee-project assignments."""

    def get_projects(self, department_id: int | None = None) -> list[dict[str, Any]]:
        """Return all projects, optionally filtered by department."""
        try:
            if department_id is not None:
                query = """
                    SELECT p.*, d.department_name
                    FROM hr_oltp.projects p
                    JOIN hr_oltp.departments d ON p.department_id = d.department_id
                    WHERE p.department_id = %s
                    ORDER BY p.project_id DESC
                """
                return self.fetch_all(query, (int(department_id),))
            query = """
                SELECT p.*, d.department_name
                FROM hr_oltp.projects p
                JOIN hr_oltp.departments d ON p.department_id = d.department_id
                ORDER BY p.project_id DESC
            """
            return self.fetch_all(query)
        except Exception as exc:
            raise RuntimeError(f"Failed to load projects: {exc}") from exc

    def generate_next_project_code(self) -> str:
        """Generate the next sequential project code."""
        try:
            row = self.fetch_one("SELECT COALESCE(MAX(project_id), 0) + 1 AS next_id FROM hr_oltp.projects")
            next_id = int(row["next_id"]) if row else 1
            return f"PRJ-ENT-{next_id:03d}"
        except Exception as exc:
            raise RuntimeError(f"Failed to generate project code: {exc}") from exc

    def create_project(self, project: Project, actor: UserSession | None = None) -> int:
        """Create a project in OLTP and sync Dim_Project in DW."""
        _require_permission(actor, "manage_projects")
        project.validate()
        try:
            query = """
                INSERT INTO hr_oltp.projects (
                    project_code, project_name, department_id, start_date, end_date, status
                ) VALUES (%s, %s, %s, %s, %s, %s)
            """
            project_id = self.insert_and_get_id(
                query,
                (
                    project.project_code.strip(),
                    project.project_name.strip(),
                    int(project.department_id),
                    project.start_date,
                    project.end_date,
                    project.status,
                ),
            )
            self.call_procedure("hr_dw.sp_sync_oltp_to_dw")
            project.project_id = project_id
            return project_id
        except Exception as exc:
            msg = str(exc)
            if "1062" in msg or "duplicate entry" in msg.lower():
                raise ValueError(
                    f"Project Code '{project.project_code.strip()}' already exists."
                ) from exc
            raise RuntimeError(f"Failed to create project: {exc}") from exc

    def assign_employee(
        self,
        employee_id: int,
        project_id: int,
        role_on_project: str,
        allocation_pct: int,
        assigned_date: date,
        actor: UserSession | None = None,
    ) -> None:
        """Assign or update an employee's project allocation in OLTP."""
        _require_permission(actor, "manage_projects")
        if not re.match(r"^[A-Za-z][A-Za-z\s\-/&]{1,59}$", role_on_project.strip()):
            raise ValueError(
                "Role on Project must be 2-60 characters and contain letters only (no numbers)."
            )
        if not (10 <= int(allocation_pct) <= 100):
            raise ValueError("Allocation percentage must be between 10 and 100.")
        try:
            # Verify employee is active, project is open, dates match, and total active allocation <= 100%
            check = self.fetch_one(
                """
                SELECT
                    (SELECT emp_code FROM hr_oltp.employees WHERE employee_id = %s) AS emp_code,
                    (SELECT attrition_flag FROM hr_oltp.employees WHERE employee_id = %s) AS attrition_flag,
                    (SELECT hire_date FROM hr_oltp.employees WHERE employee_id = %s) AS hire_date,
                    (SELECT project_code FROM hr_oltp.projects WHERE project_id = %s) AS project_code,
                    (SELECT status FROM hr_oltp.projects WHERE project_id = %s) AS project_status,
                    (SELECT start_date FROM hr_oltp.projects WHERE project_id = %s) AS project_start_date,
                    (SELECT end_date FROM hr_oltp.projects WHERE project_id = %s) AS project_end_date,
                    (
                        SELECT COALESCE(SUM(a.allocation_pct), 0)
                        FROM hr_oltp.assignments a
                        JOIN hr_oltp.projects p ON a.project_id = p.project_id
                        WHERE a.employee_id = %s
                          AND a.project_id <> %s
                          AND p.status IN ('Active', 'Delayed')
                          AND (p.end_date IS NULL OR p.end_date >= %s)
                    ) AS other_active_alloc
                """,
                (
                    int(employee_id),
                    int(employee_id),
                    int(employee_id),
                    int(project_id),
                    int(project_id),
                    int(project_id),
                    int(project_id),
                    int(employee_id),
                    int(project_id),
                    date.today(),
                ),
            )
            if not check or check["emp_code"] is None:
                raise ValueError(f"Employee ID {employee_id} does not exist.")
            if int(check["attrition_flag"] or 0) == 1:
                raise ValueError(
                    f"Cannot assign resigned/attrited employee ({check['emp_code']}) to a project."
                )
            if check["project_code"] is None:
                raise ValueError(f"Project ID {project_id} does not exist.")
            if check["project_status"] in ("Completed", "On Hold"):
                raise ValueError(
                    f"Cannot assign an employee to a completed or expired/on-hold project "
                    f"('{check['project_code']}', status: {check['project_status']})."
                )
            proj_end_dt = check["project_end_date"]
            if proj_end_dt is not None and (proj_end_dt < date.today() or assigned_date > proj_end_dt):
                raise ValueError(
                    f"Cannot assign an employee to a completed or expired project "
                    f"('{check['project_code']}' ended on {proj_end_dt})."
                )
            if check["hire_date"] is not None and assigned_date < check["hire_date"]:
                raise ValueError(
                    f"Assigned date ({assigned_date}) cannot be earlier than employee hire date ({check['hire_date']})."
                )
            if check["project_start_date"] is not None and assigned_date < check["project_start_date"]:
                raise ValueError(
                    f"Assigned date ({assigned_date}) cannot be earlier than project start date ({check['project_start_date']})."
                )
            other_alloc = int(check["other_active_alloc"] or 0)
            if other_alloc + int(allocation_pct) > 100:
                raise ValueError(
                    f"Total active allocation would reach {other_alloc + int(allocation_pct)}% "
                    f"({check['emp_code']} already holds {other_alloc}% across other open projects; max 100%)."
                )

            query = """
                INSERT INTO hr_oltp.assignments (
                    employee_id, project_id, role_on_project, allocation_pct, assigned_date
                ) VALUES (%s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                    role_on_project = VALUES(role_on_project),
                    allocation_pct = VALUES(allocation_pct),
                    assigned_date = VALUES(assigned_date)
            """
            self.execute_query(
                query,
                (
                    int(employee_id),
                    int(project_id),
                    role_on_project.strip(),
                    int(allocation_pct),
                    assigned_date,
                ),
            )
        except ValueError:
            raise
        except Exception as exc:
            raise RuntimeError(f"Failed to assign employee to project: {exc}") from exc

    def get_employee_assignments(self, employee_id: int) -> dict[int, int]:
        """Return {project_id: allocation_pct} for projects assigned to an employee."""
        try:
            rows = self.fetch_all(
                """
                SELECT project_id, allocation_pct
                FROM hr_oltp.assignments
                WHERE employee_id = %s
                """,
                (int(employee_id),),
            )
            return {int(r["project_id"]): int(r["allocation_pct"]) for r in rows}
        except Exception as exc:
            raise RuntimeError(f"Failed to load employee assignments: {exc}") from exc


class ReviewManager(DatabaseConnection):
    """Handles OLTP performance review submission and DW fact sync."""

    def submit_review(self, review: Review, actor: UserSession | None = None) -> int:
        """Insert a performance review into OLTP and sync to Fact_PerformanceReviews."""
        _require_permission(actor, "submit_review")
        review.validate()
        try:
            check = self.fetch_one(
                """
                SELECT
                    e.emp_code,
                    e.hire_date,
                    e.attrition_flag,
                    p.project_code,
                    p.start_date AS project_start_date,
                    a.allocation_pct AS assigned_alloc,
                    a.assigned_date AS assigned_date,
                    (
                        SELECT COUNT(*)
                        FROM hr_oltp.performance_reviews pr
                        WHERE pr.employee_id = %s
                          AND pr.project_id = %s
                          AND pr.review_date = %s
                    ) AS dup_count
                FROM hr_oltp.employees e
                LEFT JOIN hr_oltp.projects p ON p.project_id = %s
                LEFT JOIN hr_oltp.assignments a
                    ON a.employee_id = e.employee_id
                   AND a.project_id = p.project_id
                WHERE e.employee_id = %s
                """,
                (
                    int(review.employee_id),
                    int(review.project_id),
                    review.review_date,
                    int(review.project_id),
                    int(review.employee_id),
                ),
            )
            if not check:
                raise ValueError(f"Employee ID {review.employee_id} does not exist.")
            if int(check["attrition_flag"] or 0) == 1:
                raise ValueError(
                    f"Cannot submit a new review for resigned/attrited employee ({check['emp_code']})."
                )
            if check["project_code"] is None:
                raise ValueError(f"Project ID {review.project_id} does not exist.")
            if check["assigned_alloc"] is None:
                raise ValueError(
                    f"Cannot submit review: {check['emp_code']} is not assigned to {check['project_code']}. "
                    "Assign them in 'Projects & Assignments' first."
                )
            hire_dt = check["hire_date"]
            if hire_dt is not None and review.review_date < hire_dt:
                raise ValueError(
                    f"Review date ({review.review_date}) cannot be earlier than hire date ({hire_dt})."
                )
            proj_start_dt = check["project_start_date"]
            if proj_start_dt is not None and review.review_date < proj_start_dt:
                raise ValueError(
                    f"Review date ({review.review_date}) cannot be earlier than project start date ({proj_start_dt})."
                )
            assigned_dt = check["assigned_date"]
            if assigned_dt is not None and review.review_date < assigned_dt:
                raise ValueError(
                    f"Review date ({review.review_date}) cannot be earlier than project assigned date ({assigned_dt})."
                )
            if int(check["dup_count"] or 0) > 0:
                raise ValueError(
                    f"A performance review for {check['emp_code']} on {check['project_code']} "
                    f"dated {review.review_date} already exists."
                )

            query = """
                INSERT INTO hr_oltp.performance_reviews (
                    employee_id, project_id, review_date, performance_score,
                    job_satisfaction, work_life_balance, reviewer_notes, is_synced_to_dw
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, 0)
            """
            review_id = self.insert_and_get_id(
                query,
                (
                    int(review.employee_id),
                    int(review.project_id),
                    review.review_date,
                    float(review.performance_score),
                    int(review.job_satisfaction),
                    int(review.work_life_balance),
                    review.reviewer_notes.strip(),
                ),
            )
            self.call_procedure("hr_dw.sp_sync_oltp_to_dw")
            review.review_id = review_id
            return review_id
        except (PermissionError, ValueError):
            raise
        except Exception as exc:
            raise RuntimeError(f"Failed to submit performance review: {exc}") from exc


class AnalyticsManager(DatabaseConnection):
    """Executes analytical OLAP queries directly against the hr_dw Star Schema."""

    def get_available_years(self) -> list[int]:
        """Return distinct review years in the Data Warehouse."""
        try:
            rows = self.fetch_all(
                """
                SELECT DISTINCT dt.year
                FROM hr_dw.Fact_PerformanceReviews f
                JOIN hr_dw.Dim_Date dt ON f.date_sk = dt.date_sk
                ORDER BY dt.year ASC
                """
            )
            return [int(r["year"]) for r in rows]
        except Exception as exc:
            raise RuntimeError(f"Failed to load years: {exc}") from exc

    def get_kpi_summary(self, department_name: str = "All") -> dict[str, Any]:
        """Return headline executive KPIs from Dim_Employee (current) & Fact table."""
        try:
            dept_filter = department_name != "All"
            dept_clause = "AND department_name = %s" if dept_filter else ""
            emp_params = (department_name,) * 5 if dept_filter else ()
            # Combine current KPIs and historical SCD2 count into a single Dim_Employee scan
            emp_row = self.fetch_one(
                f"""
                SELECT
                    SUM(CASE WHEN is_current = 1 {dept_clause} THEN 1 ELSE 0 END) AS total_employees,
                    SUM(CASE WHEN is_current = 1 AND attrition_flag = 0 {dept_clause} THEN 1 ELSE 0 END) AS active_employees,
                    ROUND(
                        100.0 * SUM(CASE WHEN is_current = 1 {dept_clause} AND attrition_flag = 1 THEN 1 ELSE 0 END)
                        / NULLIF(SUM(CASE WHEN is_current = 1 {dept_clause} THEN 1 ELSE 0 END), 0),
                        2
                    ) AS attrition_rate,
                    ROUND(AVG(CASE WHEN is_current = 1 {dept_clause} THEN monthly_income END), 2) AS avg_monthly_income,
                    SUM(CASE WHEN is_current = 0 THEN 1 ELSE 0 END) AS scd_historical_versions
                FROM hr_dw.Dim_Employee
                """,
                emp_params,
            )

            if dept_filter:
                fact_row = self.fetch_one(
                    """
                    SELECT
                        COUNT(*) AS total_reviews,
                        ROUND(AVG(f.performance_score), 2) AS avg_performance_score
                    FROM hr_dw.Fact_PerformanceReviews f
                    JOIN hr_dw.Dim_Department dd ON f.dept_sk = dd.dept_sk
                    WHERE dd.department_name = %s
                    """,
                    (department_name,),
                )
            else:
                fact_row = self.fetch_one(
                    """
                    SELECT
                        COUNT(*) AS total_reviews,
                        ROUND(AVG(performance_score), 2) AS avg_performance_score
                    FROM hr_dw.Fact_PerformanceReviews
                    """
                )

            return {
                "total_employees": int(emp_row["total_employees"] or 0) if emp_row else 0,
                "active_employees": int(emp_row["active_employees"] or 0) if emp_row else 0,
                "attrition_rate": float(emp_row["attrition_rate"] or 0.0) if emp_row else 0.0,
                "avg_monthly_income": float(emp_row["avg_monthly_income"] or 0.0) if emp_row else 0.0,
                "total_reviews": int(fact_row["total_reviews"] or 0) if fact_row else 0,
                "avg_performance_score": float(fact_row["avg_performance_score"] or 0.0) if fact_row else 0.0,
                "scd_historical_versions": int(emp_row["scd_historical_versions"] or 0) if emp_row else 0,
            }
        except Exception as exc:
            raise RuntimeError(f"Failed to compute KPIs: {exc}") from exc

    def get_yoy_performance_trends(self, department_name: str = "All") -> pd.DataFrame:
        """Query Year-over-Year performance score trends using CTE + LAG()."""
        try:
            where_clause = "WHERE dd.department_name = %s" if department_name != "All" else ""
            params = (department_name,) if department_name != "All" else ()
            query = f"""
                WITH yearly_dept_perf AS (
                    SELECT
                        dt.year,
                        dd.department_name,
                        ROUND(AVG(f.performance_score), 3) AS avg_performance_score,
                        ROUND(AVG(f.job_satisfaction), 2) AS avg_satisfaction,
                        COUNT(*) AS total_reviews
                    FROM hr_dw.Fact_PerformanceReviews f
                    JOIN hr_dw.Dim_Date dt ON f.date_sk = dt.date_sk
                    JOIN hr_dw.Dim_Department dd ON f.dept_sk = dd.dept_sk
                    {where_clause}
                    GROUP BY dt.year, dd.department_name
                )
                SELECT
                    year,
                    department_name,
                    avg_performance_score,
                    LAG(avg_performance_score) OVER (
                        PARTITION BY department_name ORDER BY year
                    ) AS prev_year_score,
                    ROUND(
                        avg_performance_score - LAG(avg_performance_score) OVER (
                            PARTITION BY department_name ORDER BY year
                        ), 3
                    ) AS yoy_change,
                    avg_satisfaction,
                    total_reviews
                FROM yearly_dept_perf
                ORDER BY year ASC, department_name ASC
            """
            return self.fetch_dataframe(query, params)
        except Exception as exc:
            raise RuntimeError(f"Failed to load YoY performance trends: {exc}") from exc

    def get_top_performers_by_department(
        self, department_name: str = "All", top_n: int = 10
    ) -> pd.DataFrame:
        """Query top-performing active employees per department using DENSE_RANK()."""
        # Join reviews -> de_hist -> de_curr via emp_nk so employees keep prior review history
        # even after changing departments/roles in SCD Type 2.
        try:
            dept_filter = "AND de_curr.department_name = %s" if department_name != "All" else ""
            params: list[Any] = [department_name] if department_name != "All" else []
            params.append(int(top_n))
            query = f"""
                WITH emp_avg_scores AS (
                    SELECT
                        de_curr.emp_nk,
                        de_curr.emp_code,
                        de_curr.full_name,
                        de_curr.department_name,
                        de_curr.job_role,
                        ROUND(AVG(f.performance_score), 3) AS avg_score,
                        COUNT(f.review_sk) AS review_count
                    FROM hr_dw.Fact_PerformanceReviews f
                    JOIN hr_dw.Dim_Employee de_hist ON f.emp_sk = de_hist.emp_sk
                    JOIN hr_dw.Dim_Employee de_curr
                        ON de_curr.emp_nk = de_hist.emp_nk
                       AND de_curr.is_current = 1
                       AND de_curr.attrition_flag = 0
                    WHERE 1 = 1 {dept_filter}
                    GROUP BY
                        de_curr.emp_nk, de_curr.emp_code, de_curr.full_name,
                        de_curr.department_name, de_curr.job_role
                ),
                ranked_employees AS (
                    SELECT
                        *,
                        DENSE_RANK() OVER (
                            PARTITION BY department_name
                            ORDER BY avg_score DESC, review_count DESC
                        ) AS dept_rank,
                        ROW_NUMBER() OVER (
                            PARTITION BY department_name
                            ORDER BY avg_score DESC, review_count DESC, emp_nk ASC
                        ) AS row_cap
                    FROM emp_avg_scores
                )
                SELECT
                    dept_rank,
                    department_name,
                    emp_code,
                    full_name,
                    job_role,
                    avg_score,
                    review_count
                FROM ranked_employees
                WHERE dept_rank <= %s AND row_cap <= %s
                ORDER BY department_name ASC, dept_rank ASC, emp_code ASC
            """
            params.append(int(top_n))
            return self.fetch_dataframe(query, tuple(params))
        except Exception as exc:
            raise RuntimeError(f"Failed to load top performers: {exc}") from exc

    def get_attrition_risk_analysis(self, department_name: str = "All") -> pd.DataFrame:
        """Query attrition rate by department and overtime status using CTEs."""
        try:
            dept_filter = "AND de_curr.department_name = %s" if department_name != "All" else ""
            params = (department_name,) if department_name != "All" else ()
            query = f"""
                WITH latest_emp_review AS (
                    SELECT
                        de_curr.emp_nk,
                        de_curr.department_name,
                        de_curr.overtime,
                        de_curr.attrition_flag,
                        de_curr.monthly_income,
                        f.job_satisfaction,
                        f.work_life_balance,
                        ROW_NUMBER() OVER (
                            PARTITION BY de_curr.emp_nk ORDER BY f.date_sk DESC
                        ) AS rn
                    FROM hr_dw.Dim_Employee de_curr
                    LEFT JOIN hr_dw.Dim_Employee de_hist
                        ON de_hist.emp_nk = de_curr.emp_nk
                    LEFT JOIN hr_dw.Fact_PerformanceReviews f
                        ON f.emp_sk = de_hist.emp_sk
                    WHERE de_curr.is_current = 1 {dept_filter}
                )
                SELECT
                    department_name,
                    overtime,
                    COUNT(*) AS headcount,
                    SUM(attrition_flag) AS attrition_count,
                    ROUND(100.0 * SUM(attrition_flag) / NULLIF(COUNT(*), 0), 2) AS attrition_rate_pct,
                    ROUND(AVG(monthly_income), 2) AS avg_monthly_income,
                    ROUND(AVG(job_satisfaction), 2) AS avg_job_satisfaction
                FROM latest_emp_review
                WHERE rn = 1 OR rn IS NULL
                GROUP BY department_name, overtime
                ORDER BY attrition_rate_pct DESC
            """
            return self.fetch_dataframe(query, params)
        except Exception as exc:
            raise RuntimeError(f"Failed to load attrition analysis: {exc}") from exc

    def get_project_bottleneck_analysis(self, department_name: str = "All") -> pd.DataFrame:
        """Analyze project workload (allocation %) vs performance & delivery status."""
        try:
            where_clause = "WHERE dd.department_name = %s" if department_name != "All" else ""
            params = (department_name,) if department_name != "All" else ()
            query = f"""
                SELECT
                    dp.project_code,
                    dp.project_name,
                    dp.status,
                    COUNT(DISTINCT f.emp_sk) AS staff_count,
                    COUNT(f.review_sk) AS review_count,
                    ROUND(AVG(f.allocation_pct), 1) AS avg_allocation_pct,
                    ROUND(AVG(f.performance_score), 2) AS avg_performance_score,
                    ROUND(AVG(f.work_life_balance), 2) AS avg_work_life_balance
                FROM hr_dw.Fact_PerformanceReviews f
                JOIN hr_dw.Dim_Project dp ON f.project_sk = dp.project_sk
                JOIN hr_dw.Dim_Department dd ON f.dept_sk = dd.dept_sk
                {where_clause}
                GROUP BY dp.project_sk, dp.project_code, dp.project_name, dp.status
                ORDER BY avg_allocation_pct DESC, avg_performance_score ASC
            """
            return self.fetch_dataframe(query, params)
        except Exception as exc:
            raise RuntimeError(f"Failed to load project bottleneck analysis: {exc}") from exc
