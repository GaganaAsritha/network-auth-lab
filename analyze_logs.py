from collections import defaultdict

ip_count = defaultdict(int)
user_count = defaultdict(int)

with open("auth.log", "r") as f:
    for line in f:
        parts = line.strip().split("|")

        ip_part = parts[1].strip()
        user_part = parts[2].strip()

        ip = ip_part.split(":")[1].strip()
        user = user_part.split(":")[1].strip()

        ip_count[ip] += 1
        if user != "-":
            user_count[user] += 1


print("Top IPs:")
for ip, count in sorted(ip_count.items(), key=lambda x: x[1], reverse=True):
    print(f"{ip} -> {count} attempts")


print("\nTop Users:")
for user, count in sorted(user_count.items(), key=lambda x: x[1], reverse=True):
    print(f"{user} -> {count} attempts")