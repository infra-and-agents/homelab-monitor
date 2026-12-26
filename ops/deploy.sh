#!/bin/bash
# Deploy one tested build of monitor.py.  Generic version of the script each private release has; all values are placeholders.
# Refuses unless the local build is the tested one, the live file is the version this build was made from, and no
# scheduled run is close.  Every step is gated with an explicit exit (set -e alone is not trusted here).
# Rollback: ops/rollback.sh
set -uo pipefail
H=monitor@nas-01                       # placeholder: login on the server
A=/opt/monitor                         # the live folder on the server
L=$(cd "$(dirname "$0")/.." && pwd)    # this repository
NEW=REPLACE_WITH_SHA256_OF_THE_TESTED_BUILD
OLD=REPLACE_WITH_SHA256_OF_THE_EXPECTED_LIVE_VERSION

sum() { sha256sum | cut -c1-64; }
live() { ssh -o BatchMode=yes "$H" "cat $A/monitor.py" | sum; }

# 1. Guards: nothing is changed before all of them pass
[ "$(sum < "$L/agent/monitor.py")" = "$NEW" ] || { echo "STOP: the local build is not the tested one"; exit 1; }
[ "$(live)" = "$OLD" ] || { echo "STOP: the live version is not the one this build was made from"; exit 1; }
m=$(( 10#$(date +%M) % 15 ))
{ [ "$m" -ge 2 ] && [ "$m" -le 11 ]; } || { echo "STOP: wait until 2-11 minutes past a quarter hour (no scheduled run)"; exit 1; }

# 2. Install: upload beside the live file, keep the old one, swap in one move
ssh -o BatchMode=yes "$H" "cat > $A/monitor.py.new" < "$L/agent/monitor.py" || { echo "STOP: upload failed (nothing installed)"; exit 1; }
[ "$(ssh -o BatchMode=yes "$H" "cat $A/monitor.py.new" | sum)" = "$NEW" ] || { echo "STOP: the upload is damaged (nothing installed)"; exit 1; }
ssh -o BatchMode=yes "$H" "cp -p $A/monitor.py $A/monitor.py.previous && mv $A/monitor.py.new $A/monitor.py" || { echo "DEPLOY FAILED: run ops/rollback.sh"; exit 1; }
[ "$(live)" = "$NEW" ] || { echo "DEPLOY FAILED: the live file is not the new build - run ops/rollback.sh"; exit 1; }
echo "deployed $(date '+%F %T'): $NEW"

# 3. Check: one manual run, then read its own record from the database
T0=$(ssh -o BatchMode=yes "$H" "date '+%Y-%m-%dT%H:%M:%S'") || { echo "CHECK FAILED: no clock - run ops/rollback.sh"; exit 1; }
ssh -o BatchMode=yes "$H" "python3 $A/monitor.py >> $A/monitor.log 2>&1" || { echo "CHECK FAILED: the run ended with an error - run ops/rollback.sh"; exit 1; }
LAST=$(ssh -o BatchMode=yes "$H" "python3 - $A/agent.db" <<'PY'
import sqlite3, sys
r = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True).execute("select started_at, ok from runs order by id desc limit 1").fetchone()
print(r[0], r[1])
PY
) || { echo "CHECK FAILED: the run record cannot be read - run ops/rollback.sh"; exit 1; }
read -r STARTED OK <<< "$LAST"
if [ "$OK" = "1" ] && [[ ! "$STARTED" < "$T0" ]]; then
  echo "CHECK PASSED: run of $STARTED is ok"
else
  echo "CHECK FAILED: last run '$LAST' - run ops/rollback.sh"
  exit 1
fi
