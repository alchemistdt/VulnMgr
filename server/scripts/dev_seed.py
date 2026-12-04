"""Creates a demo company, two test users and an enrollment key for local testing.
Credentials are written to server/data/dev-credentials.txt (git-ignored), not printed.

    .venv\\Scripts\\python.exe scripts\\dev_seed.py
"""
import os
import pathlib
import secrets
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent
os.chdir(HERE)
sys.path.insert(0, str(HERE))

from sqlalchemy import select  # noqa: E402

from app.db import SessionLocal, set_bypass  # noqa: E402
from app.models import EnrollmentKey, Tenant, User  # noqa: E402
from app.security import encrypt, hash_password, new_enrollment_key, sha256_hex  # noqa: E402

OUT = HERE / "data" / "dev-credentials.txt"


def main() -> None:
    if OUT.exists():
        print(f"Already seeded; credentials are in {OUT}")
        return
    lines = []
    with SessionLocal() as db:
        set_bypass(db)
        tenant = db.scalar(select(Tenant).where(Tenant.name == "Demo Company")) or Tenant(name="Demo Company")
        db.add(tenant)
        db.flush()
        for email, role, tid in (("admin@vulnmgr.test", "platform_admin", None),
                                 ("it@demo.test", "company_admin", tenant.id)):
            if db.scalar(select(User).where(User.email == email)):
                continue
            pw = secrets.token_urlsafe(12)
            db.add(User(email=email, role=role, tenant_id=tid, password_hash=hash_password(pw)))
            lines.append(f"{role:15} {email}  {pw}")
        full, key_id, secret = new_enrollment_key()
        db.add(EnrollmentKey(tenant_id=tenant.id, key_id=key_id, secret_hash=sha256_hex(secret),
                             secret_enc=encrypt(full), name="Dev key"))
        lines.append(f"enrollment key  {full}")
        db.commit()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n")
    print(f"Seeded 'Demo Company'. Credentials written to {OUT}")


if __name__ == "__main__":
    main()
