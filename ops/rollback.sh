#!/bin/bash
# One-step rollback: put the previous version back, then run it once.  Generic version; all values are placeholders.
# The database needs nothing: an older version ignores columns that a newer one added.
set -uo pipefail
H=monitor@nas-01                       # placeholder: login on the server
A=/opt/monitor
OLD=REPLACE_WITH_SHA256_OF_THE_PREVIOUS_VERSION

sum() { sha256sum | cut -c1-64; }
[ "$(ssh -o BatchMode=yes "$H" "cat $A/monitor.py.previous" | sum)" = "$OLD" ] || { echo "STOP: the saved copy is not the previous version (nothing changed)"; exit 1; }
ssh -o BatchMode=yes "$H" "cp -p $A/monitor.py.previous $A/monitor.py.new && mv $A/monitor.py.new $A/monitor.py" || { echo "ROLLBACK FAILED: nothing was swapped"; exit 1; }
[ "$(ssh -o BatchMode=yes "$H" "cat $A/monitor.py" | sum)" = "$OLD" ] || { echo "ROLLBACK DID NOT INSTALL: look at $A on the server"; exit 1; }
ssh -o BatchMode=yes "$H" "python3 $A/monitor.py >> $A/monitor.log 2>&1" || { echo "ROLLED BACK, but the run ended with an error: read $A/monitor.log"; exit 1; }
echo "rolled back $(date '+%F %T'): live = $OLD, one run done"
