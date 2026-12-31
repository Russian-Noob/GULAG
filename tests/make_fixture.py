"""Recreate the synthetic SQLite input without opening any real profile."""
import json
from pathlib import Path
import sqlite3

folder = Path(__file__).resolve().parent / "data"
folder.mkdir(exist_ok=True)
db = sqlite3.connect(":memory:")
db.executescript("""
CREATE TABLE subscriptions(id INTEGER, isEnabled INTEGER);
CREATE TABLE servers(id TEXT, fullConfigJson TEXT, name TEXT, subscriptionId INTEGER);
INSERT INTO subscriptions VALUES (1,1),(2,0);
""")
for ident, ip, subscription in [("chosen","1.1.1.1",1),("second","8.8.8.8",1),("chosen","9.9.9.9",2)]:
    outbound = {"protocol":"vless", "settings":{"vnext":[{"address":ip,"port":443,"users":[{"id":"synthetic-value"}]}]}, "streamSettings":{"network":"grpc"}}
    db.execute("INSERT INTO servers VALUES (?,?,?,?)", (ident, json.dumps({"outbounds":[outbound]}), "Test 🇵🇱", subscription))
db.commit()
(folder/"incy.db").write_bytes(db.serialize())
db.close()
(folder/"preferences.json").write_text(json.dumps(dict(selectedServerId="chosen",lastConnectedServerId="chosen",autoConnect=True,tunnelMode="tun")), encoding="utf-8")
