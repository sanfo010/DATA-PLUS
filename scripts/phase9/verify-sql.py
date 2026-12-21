"""Validate the disposable CLI stack. Never accept a remote connection string."""
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import unquote, urlsplit

project = Path(os.environ["PHASE9_STACK"]).resolve(strict=True)
status = subprocess.run(
    ["supabase", "status", "--env", "--output-format", "json"],
    cwd=project, check=True, capture_output=True,
)
db = urlsplit(json.loads(status.stdout)["DB_URL"])
if (db.hostname != "127.0.0.1" or db.path != "/postgres" or db.username != "postgres"
        or not db.port or not db.password):
    raise SystemExit("A local disposable PostgreSQL instance is required.")
password = unquote(db.password)
if any(ch.isspace() for ch in password):
    raise SystemExit("Unsupported local password format.")
env = {
    "PATH": os.environ["PATH"], "PGHOST": "127.0.0.1", "PGPORT": str(db.port),
    "PGUSER": "postgres", "PGDATABASE": "postgres", "PGPASSWORD": password,
    "PGCONNECT_TIMEOUT": "5", "PGOPTIONS": "-c dataplus.local_sql_test=enabled "
    + "-c dataplus.local_sql_test_password=" + password,
}
psql = ["psql", "-X", "-w", "--set", "ON_ERROR_STOP=1"]
applied = subprocess.check_output(
    psql + ["-Atc", "select version from supabase_migrations.schema_migrations order by version"],
    env=env, text=True,
).splitlines()
expected = sorted(p.name.split("_", 1)[0] for p in Path("supabase/migrations").glob("*.sql"))
if len(expected) != 10 or applied != expected:
    raise SystemExit("The PostgreSQL migration history does not match the ten repository versions.")
print("Verified all ten migration versions in PostgreSQL.")
# Errors from dblink can contain connection parameters. Keep raw diagnostics off CI logs.
for suite in ("profiles_permissions", "wireguard_peer_revocation_saga"):
    result = subprocess.run(
        psql + ["--file", f"supabase/tests/{suite}.test.sql"],
        capture_output=True, env=env, text=True,
    )
    if result.returncode or not result.stdout.rstrip().endswith("ROLLBACK"):
        for line in result.stderr.splitlines():
            if line.startswith("psql:"):
                print(line.split(":", 3)[0:3])
        raise SystemExit(f"{suite} SQL assertions failed.")
    print(f"{suite} assertions and test rollback completed.")
