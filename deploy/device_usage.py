"""Local root collector. No access logs, addresses, client labels or credentials in output."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import sqlite3
import tempfile
import time

runtime = Path('/var/lib/proxy-policy/runtime')
user = pwd.getpwnam('proxy-policy')
with sqlite3.connect('file:/etc/x-ui/x-ui.db?mode=ro', uri=True) as db:
    rows = {hashlib.sha256(uid.encode()).hexdigest(): dict(
        up=up, down=down, enabled=bool(enabled), last=last)
        for uid, enabled, up, down, last in db.execute("""
            SELECT c.uuid,c.enable,coalesce(sum(t.up),0),coalesce(sum(t.down),0),max(t.last_online)
            FROM clients c LEFT JOIN client_traffics t ON c.email=t.email
            WHERE c.uuid IS NOT NULL AND c.uuid!='' GROUP BY c.id
        """)}
with tempfile.NamedTemporaryFile(mode='w',dir=runtime,delete=False) as stream:
    json.dump(dict(rows=rows,time=int(time.time())),stream)
    os.fchown(stream.fileno(),user.pw_uid,user.pw_gid)
os.replace(stream.name,runtime/'usage.json')
