import json
from collections import defaultdict

ip_count = defaultdict(int)
user_count = defaultdict(int)

with open("auth.log", "r") as f:
    for line in f:
        log = json.loads(line)

        ip = log["ip"]
        user = log["user"]

        ip_count[ip] +=1

        if user != "-":
            user_count[user] +=1