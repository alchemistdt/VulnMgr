"""Admin CLI.

  python -m app.cli create-tenant "Acme Ltd"
  python -m app.cli create-user --email admin@example.com --role platform_admin
  python -m app.cli create-user --email it@acme.com --role company_admin --tenant "Acme Ltd"
  python -m app.cli list-tenants

The password is read from VM_NEW_PASSWORD, or prompted for.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys

from sqlalchemy import func, select

from .audit import audit
from .db import SessionLocal, set_bypass
from .models import ROLES, Tenant, User
from .security import hash_password, password_problem


def _password() -> str:
    pw = os.environ.get("VM_NEW_PASSWORD")
    if pw:
        return pw
    pw = getpass.getpass("Password: ")
    if pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match")
    return pw


def create_tenant(name: str) -> None:
    with SessionLocal() as db:
        set_bypass(db)
        if db.scalar(select(Tenant).where(func.lower(Tenant.name) == name.lower())):
            sys.exit(f"Company {name!r} already exists")
        t = Tenant(name=name)
        db.add(t)
        db.flush()
        audit(db, "tenant.created", tenant_id=t.id, actor="system", actor_name="cli", target_type="tenant",
              target_id=t.id, details={"name": name})
        db.commit()
        print(f"Created company {name!r} id={t.id}")


def create_user(email: str, role: str, tenant_name: str | None, name: str) -> None:
    if role not in ROLES:
        sys.exit(f"Role must be one of {', '.join(ROLES)}")
    if role != "platform_admin" and not tenant_name:
        sys.exit("--tenant is required for company roles")
    pw = _password()
    problem = password_problem(pw)
    if problem:
        sys.exit(problem)
    with SessionLocal() as db:
        set_bypass(db)
        email = email.strip().lower()
        if db.scalar(select(User).where(User.email == email)):
            sys.exit(f"User {email} already exists")
        tenant = None
        if role != "platform_admin":
            tenant = db.scalar(select(Tenant).where(func.lower(Tenant.name) == tenant_name.lower()))
            if tenant is None:
                sys.exit(f"Company {tenant_name!r} not found")
        u = User(email=email, name=name, role=role, tenant_id=tenant.id if tenant else None,
                 password_hash=hash_password(pw))
        db.add(u)
        db.flush()
        audit(db, "user.created", tenant_id=u.tenant_id, actor="system", actor_name="cli", target_type="user",
              target_id=u.id, details={"email": email, "role": role})
        db.commit()
        print(f"Created {role} {email}" + (f" in {tenant.name!r}" if tenant else ""))


def list_tenants() -> None:
    with SessionLocal() as db:
        set_bypass(db)
        for t in db.scalars(select(Tenant).order_by(Tenant.name)):
            print(f"{t.id}  {'active  ' if t.is_active else 'disabled'}  {t.name}")


def main() -> None:
    p = argparse.ArgumentParser(prog="python -m app.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("create-tenant")
    s.add_argument("name")
    s = sub.add_parser("create-user")
    s.add_argument("--email", required=True)
    s.add_argument("--role", required=True, choices=ROLES)
    s.add_argument("--tenant")
    s.add_argument("--name", default="")
    sub.add_parser("list-tenants")
    s = sub.add_parser("msrc-sync", help="download Microsoft security data now and re-check all assets")
    s.add_argument("--months", type=int, default=None)
    s.add_argument("--force", action="store_true", help="reload every document, not only new or revised ones")
    a = p.parse_args()
    if a.cmd == "msrc-sync":
        import json
        import logging

        from .services import msrc

        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
        print(json.dumps(msrc.sync(months=a.months, force=a.force), indent=2, default=str))
        return
    if a.cmd == "create-tenant":
        create_tenant(a.name.strip())
    elif a.cmd == "create-user":
        create_user(a.email, a.role, a.tenant, a.name)
    elif a.cmd == "list-tenants":
        list_tenants()


if __name__ == "__main__":
    main()
