"""Validate the disposable CLI stack. Never accept a remote connection string."""
import json
import os
from pathlib import Path
import subprocess
import sys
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
if sys.argv[1:] == ["--empty-rehearsal"]:
    script = Path("scripts/phase9/rehearse-upgrade.sql")
    files = [Path(line.split()[-1]).name for line in script.read_text().splitlines()
             if line.startswith(r"\ir ")]
    if len(files) != 10 or files != sorted(p.name for p in Path("supabase/migrations").glob("*.sql")):
        raise SystemExit("Rehearse exactly the ten repository migrations in order.")
    result = subprocess.run(psql + ["--file", str(script)], capture_output=True, env=env, text=True)
    if (result.returncode or "PHASE9_UPGRADE_AND_ROLLBACK_OK" not in result.stdout.splitlines()
            or not result.stdout.rstrip().endswith("ROLLBACK")):
        for line in result.stderr.splitlines():
            if line.startswith("psql:") and "ERROR:" in line:
                print(line.split(":", 3)[:3])
        raise SystemExit("Local upgrade rehearsal failed.")
    print("PASS M6 to M10, nine populated tables preserved, legacy peer unbound, rolled back to M6.")
    sys.exit(0)
if len(sys.argv) != 1:
    raise SystemExit("Unexpected arguments.")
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
