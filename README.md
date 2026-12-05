# EligibleStampIE

EligibleStampIE is my project for the Secure Web Development module. I built a system to help international students in Ireland (Stamp 2) [1] prove they can work without handing over their passports or IRP cards to employers.

Author: Pooja Raju (GitHub: poojarajgowda-crypto)
Student ID: 25234731 
Video Demo: [Insert YouTube Link Here]

## Why did I build this?

If you're a student in Ireland, you know the struggle. Employers need to check your work eligibility, so they ask for a copy of your IRP card. But handing over your passport or IRP card is risky-if that data gets leaked, it's a huge identity theft problem.

I wanted to solve this by creating a "trust chain" where the student stays in control. The student uploads their IRP, the college verifies it, the document is deleted immediately and the student can send a secure link to an employer. The employer only sees that they are verified, not their actual document.

## What does the app actually do? (Usage Guidelines)

There are four types of users:

*   **Admin:** Logs in (using the credentials set in `.env`), sets up MFA and creates Verifier accounts. They can also view the audit log.
*   **Student:** Registers with an IRP number, logs in, uploads their document and waits for verification. Once verified, they generate a secure link for a specific employer.
*   **Verifier (College):** Logs in, views the uploaded document and approves or rejects it. If rejected, the student sees a fixed reason. The file is deleted straight away and only a SHA-256 hash is kept.
*   **Employer:** Registers, logs in and pastes the link provided by the student. They can see the student's eligibility and log the hours the student works.

**Step-by-step flow:**
1. Admin logs in and creates a Verifier account.
2. Student registers, logs in and uploads an IRP document.
3. Verifier logs in, views the document and clicks Approve or Reject.
4. Student logs back in, enters the employer's email, chooses a link duration (7, 30, or 180 days) and generates the link.
5. Employer logs in, opens the link and sees "✅ Verified Student".
6. Employer can log hours worked, the app will show a per-student weekly total and warn them if the student exceeds the limit (20 hours in term time, 40 hours in the holiday periods).
7. Student can revoke the link at any time.
8. Students and employers can delete their own accounts, the Admin can delete non-admin users.

## How is it secure?

I followed the OWASP Top 10:2025 [2] and tried to build security into every step:

*   **MFA for everyone:** Even students need to scan a QR code and use an authenticator app (e.g., Google or Microsoft Authenticator) to log in.
*   **Data Minimisation:** The IRP document is physically deleted from the server after verification, following the GDPR data minimisation principle [3]. Only a SHA-256 hash is kept as proof.
*   **Upload Validation:** I wrote a custom magic-byte check to make sure people can't upload a virus disguised as a .jpg.
*   **Employer-Bound Links:** If an employer forwards the link to someone else, it won't work. The app checks their email address against the one the student chose.
*   **Tamper-Evident Logs:** I used an HMAC-SHA256 hash chain for the admin audit logs. If someone tries to hack the database and change a log, the app will instantly detect it.
*   **SQL Injection Prevention:** I used SQLAlchemy ORM (parameterised queries) everywhere, as recommended by the OWASP Cheat Sheet Series [4], so SQLi attacks fail.
*   **XSS/SSTI Protection:** Most pages use Jinja2 templates, which auto-escape variables. A few simple success messages still use f-strings, but these are mitigated by the Content Security Policy.
*   **Secure Sessions:** Cookies are set to `HttpOnly` and `SameSite=Lax` [5], with a 30-minute timeout.
*   **Brute-Force Protection:** More than 5 login attempts per minute from the same IP are blocked (returning a 429 Too Many Requests page).
*   **CSRF Protection:** Every form has a hidden token to stop Cross-Site Request Forgery.
*   **Security Headers:** I added CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy.
*   **Error Handling:** Custom 400, 403, 404, 429 and 500 pages.
*   **Role Checks:** Every route checks the user's role server-side to prevent IDOR.

## Project Structure

Everything is inside `app.py` (I used Flask's monolithic structure to keep it simple and easy to demo).

*   `app.py` - The main code (database models, routes, security features).
*   `admin.py` - A tiny script I run once to create the first Admin account.
*   `test_app.py` - My automated tests using Pytest.
*   `requirements.txt` - The Python packages needed.
*   `.env.example` - A template showing which environment variables are required (the real `.env` is ignored by Git).

## How to run it locally

1. Clone the repo and open the folder.
2. Set up a virtual environment: `python -m venv venv`
3. Activate it: `venv\Scripts\activate`
4. Install the packages: `pip install -r requirements.txt`
5. Copy `.env.example` to `.env` and set `SECRET_KEY`, `ADMIN_EMAIL` and `ADMIN_PASSWORD`.
6. Run `python admin.py` to set up the first admin account using the values from `.env`.
7. Run `python app.py` and open `http://127.0.0.1:5000`.

## Testing and SAST

I ran **Bandit** [6] for SAST. It initially flagged my hardcoded secret key and `debug=True`. I fixed both of these (moved the key to `.env` and turned debug off) and the final scan passed with zero issues.

I also wrote **11 automated tests using Pytest**. They test things like password hashing, duplicate IRP numbers, MFA redirects, file upload validation, admin deletion protection and the HMAC audit chain tampering. All 11 tests pass. (SQL injection was tested manually by typing `' OR '1'='1` into the login form and it failed as expected).

Manual code review also found issues Bandit missed, which I fixed: a server-side template injection on the verifier page, an MFA setup route that could re-show an existing secret, a fallback secret key in the code (which I removed so the app only uses the key from `.env`), an admin option in the registration dropdown, a `csrf.exempt` on link generation and delete links that used GET instead of POST.

## Known Limitations (Things I would improve with more time)

*   The system doesn't actually connect to the Irish Immigration Service (ISD) API. The verifier has to manually check the IRP number against the photo.
*   Rejection reasons are currently a fixed message. A future version should let the Verifier type a custom reason.
*   Employers can register themselves. In a real app, I would make the Admin approve them first (maybe using their CRO number) to stop fake employers.
*   Only one active share link per student can exist at a time.
*   Rate limiting uses in-memory storage and resets on restart (production would use Redis).
*   TOTP secrets are not encrypted at rest.
*   `datetime.utcnow()` is deprecated, I would migrate to timezone-aware datetimes.
*   No password strength policy yet.
*   Move all remaining f-string HTML into escaped Jinja2 templates.
*   I am using SQLite and Flask's development server. In production, I would use PostgreSQL and Gunicorn with HTTPS.

## Contributions and References

**My contributions:** I designed the trust chain, wrote the entire Flask application, created the automated test suite and wrote this documentation.

**Libraries and frameworks used:** Flask, Flask-SQLAlchemy, Flask-Login, Flask-WTF, Flask-Limiter, Werkzeug, PyOTP, qrcode, python-dotenv, pytest, Bandit.

**References:**

[1] Immigration Service Delivery (Ireland), "Planning to Study in Ireland," n.d. [Online]. Available: https://www.irishimmigration.ie/coming-to-study-in-ireland/planning-to-study-in-ireland/. [Accessed: Nov. 19, 2026].

[2] OWASP Foundation, "OWASP Top 10:2025," 2025. [Online]. Available: https://top10.owasp.org/2025/. [Accessed: Nov. 20, 2026].

[3] Data Protection Commission (Ireland), "Principles of Data Protection," n.d. [Online]. Available: https://dataprotection.ie/individuals/data-protection-basics/principles-data-protection. [Accessed: Nov. 20, 2026].

[4] OWASP Foundation, "OWASP Cheat Sheet Series," n.d. [Online]. Available: https://cheatsheetseries.owasp.org/. [Accessed: Nov. 23, 2026].

[5] Pallets Projects, "Flask Documentation," n.d. [Online]. Available: https://flask.palletsprojects.com/. [Accessed: Nov. 23, 2026].

[6] PyCQA, "Bandit Documentation," n.d. [Online]. Available: https://bandit.readthedocs.io/en/latest/. [Accessed: Nov. 28, 2026].