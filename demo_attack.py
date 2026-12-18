"""Brute-force simulation against YOUR OWN local test account only."""
import http.cookiejar, re, sys, urllib.error, urllib.parse, urllib.request

URL = "http://127.0.0.1:5000/login"
user = sys.argv[1] if len(sys.argv) > 1 else "testuser"
web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
page = web.open(URL).read().decode()
csrf = re.search(r'name="csrf" value="(\w+)"', page).group(1)

for i in range(1, 7):
    data = urllib.parse.urlencode({"csrf": csrf, "username": user, "password": f"wrong-guess-{i}"}).encode()
    try:
        web.open(URL, data)
    except urllib.error.HTTPError as e:
        print(f"Attempt {i}: rejected ({e.code})")
print("Now log in normally and check the dashboard.")
