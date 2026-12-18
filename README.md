# Account Activity Monitor

A web dashboard that records login activity, scores each login for risk, and alerts users to suspicious patterns such as repeated failed attempts.

## What it does
- Records every login attempt (time, IP address, device, result)
- Flags suspicious patterns, for example 5 or more failed attempts in 10 minutes
- Asks for an authenticator-app code when a login looks risky
- Dashboard with login history and a "This wasn't me" button that signs out all sessions and forces a new password
- Passwords are stored as Argon2 hashes, and forms are protected against CSRF

## Run it (Windows)
1. Install Python from python.org
2. Open a terminal in the project folder and run:

```
py -m pip install -r requirements.txt
py app.py
```

3. Open http://127.0.0.1:5000 and create an account. Add the key shown to an authenticator app.

## Demo
1. Log in once, then log out.
2. In a second terminal run `py demo_attack.py YOUR_USERNAME`
3. Log in with the correct password. The app asks for your authenticator code, and the dashboard shows red rows explaining why.

Only run the attack script against your own test account.

## Limits
- Runs locally with Flask's development server, not production ready
- Authenticator keys are stored unencrypted in the database
