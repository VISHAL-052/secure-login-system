from flask import (
    Flask,
    render_template,
    request,
    redirect,
    session
)

import bcrypt
import sqlite3
import random


app = Flask(__name__)

# =========================
# Secret Key
# =========================

app.secret_key = "supersecretkey"


# =========================
# Database Connection
# =========================

connection = sqlite3.connect(
    "users.db",
    check_same_thread=False
)

cursor = connection.cursor()


# =========================
# Create Users Table
# =========================

cursor.execute(
    '''
    CREATE TABLE IF NOT EXISTS users (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        username TEXT UNIQUE,

        password TEXT
    )
    '''
)

connection.commit()


# =========================
# Registration Route
# =========================

@app.route("/", methods=["GET", "POST"])
def index():

    message = ""

    if request.method == "POST":

        username = request.form["username"]

        password = request.form["password"]

        # =========================
        # Input Validation
        # =========================

        if len(username) < 4:

            message = (
                "Username must be at least 4 characters!"
            )

            return render_template(
                "index.html",
                message=message
            )

        if len(password) < 8:

            message = (
                "Password must be at least 8 characters!"
            )

            return render_template(
                "index.html",
                message=message
            )

        # =========================
        # Password Hashing
        # =========================

        hashed_password = bcrypt.hashpw(
            password.encode("utf-8"),
            bcrypt.gensalt()
        )

        try:

            # =========================
            # SQL Injection Safe Query
            # =========================

            cursor.execute(

                "INSERT INTO users (username, password) VALUES (?, ?)",

                (
                    username,
                    hashed_password.decode("utf-8")
                )
            )

            connection.commit()

            message = (
                f"User {username} registered successfully!"
            )

        except:

            message = (
                "Username already exists!"
            )

    return render_template(
        "index.html",
        message=message
    )


# =========================
# Login Route
# =========================

@app.route("/login", methods=["GET", "POST"])
def login():

    message = ""

    if request.method == "POST":

        username = request.form["username"]

        password = request.form["password"]

        # =========================
        # Secure Database Query
        # =========================

        cursor.execute(

            "SELECT password FROM users WHERE username = ?",

            (username,)
        )

        user = cursor.fetchone()

        if user:

            stored_password = user[0]

            # =========================
            # Verify Password
            # =========================

            if bcrypt.checkpw(

                password.encode("utf-8"),

                stored_password.encode("utf-8")
            ):

                # =========================
                # Generate OTP
                # =========================

                otp = random.randint(
                    100000,
                    999999
                )

                print(
                    f"Your OTP is: {otp}"
                )

                # Store OTP temporarily

                session["otp"] = otp

                session["temp_user"] = username

                return redirect("/verify")

            else:

                message = "Invalid password!"

        else:

            message = "User not found!"

    return render_template(
        "login.html",
        message=message
    )


# =========================
# OTP Verification Route
# =========================

@app.route("/verify", methods=["GET", "POST"])
def verify():

    message = ""

    if request.method == "POST":

        entered_otp = request.form["otp"]

        stored_otp = session.get("otp")

        if int(entered_otp) == stored_otp:

            # =========================
            # Create Final Session
            # =========================

            session["user"] = session["temp_user"]

            # Remove temporary OTP data

            session.pop("otp", None)

            session.pop("temp_user", None)

            return redirect("/dashboard")

        else:

            message = "Invalid OTP!"

    return render_template(
        "verify.html",
        message=message
    )


# =========================
# Dashboard Route
# =========================

@app.route("/dashboard")
def dashboard():

    if "user" in session:

        return render_template(

            "dashboard.html",

            username=session["user"]
        )

    return redirect("/login")


# =========================
# Logout Route
# =========================

@app.route("/logout")
def logout():

    session.pop("user", None)

    return redirect("/login")


# =========================
# Run Flask App
# =========================

if __name__ == "__main__":

    app.run(debug=True)