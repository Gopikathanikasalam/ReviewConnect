
import json
import os
import sqlite3
import secrets
import hashlib
import hmac
import smtplib

from pathlib import Path
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import (
    Flask,
    request,
    jsonify,
    send_from_directory,
    session
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = BASE_DIR / "database.db"

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "local-development-secret-change-before-deployment"
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)


# DATABASE CONNECTION
def connect_db():
    connection = sqlite3.connect(DB_NAME)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


# GET LOGGED-IN USER
def get_logged_in_user(connection):
    user_id = session.get("user_id")

    if not user_id:
        return None

    return connection.execute("""
        SELECT id, name, email, email_verified
        FROM users
        WHERE id = ?
    """, (user_id,)).fetchone()


# CREATE EMAIL VERIFICATION TABLES
def create_email_verification_tables(connection):
    user_columns = [
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(users)"
        ).fetchall()
    ]

    if "email_verified" not in user_columns:
        connection.execute("""
            ALTER TABLE users
            ADD COLUMN email_verified INTEGER DEFAULT 1
        """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS email_otps (
            email TEXT PRIMARY KEY,
            otp_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            attempts INTEGER DEFAULT 0,
            last_sent TEXT NOT NULL
        )
    """)


# HASH OTP
def hash_otp(otp):
    return hashlib.sha256(otp.encode()).hexdigest()


# SEND GMAIL OTP
def send_otp_email(email, otp):
    gmail_address = os.environ.get("GMAIL_ADDRESS")
    gmail_password = os.environ.get("GMAIL_APP_PASSWORD")

    if not gmail_address or not gmail_password:
        raise RuntimeError("Gmail settings are not configured")

    message = EmailMessage()
    message["Subject"] = (
        "Verify Your Email - Review and Recommendation System"
    )
    message["From"] = gmail_address
    message["To"] = email

    message.set_content(f"""
Hello!

Welcome to the Review and Recommendation System.

Your email verification OTP is:

{otp}

This OTP is valid for 5 minutes.

Do not share this OTP with anyone.

If you did not register, you can ignore this email.

Thank you!
Review and Recommendation System
""")

    with smtplib.SMTP_SSL(
        "smtp.gmail.com",
        465,
        timeout=20
    ) as server:
        server.login(gmail_address, gmail_password)
        server.send_message(message)


# CREATE REVIEW TABLE
def create_reviews_table(connection):
    connection.execute("""
        CREATE TABLE IF NOT EXISTS reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_name TEXT NOT NULL,
            review_title TEXT DEFAULT '',
            name TEXT NOT NULL,
            rating INTEGER NOT NULL,
            review_text TEXT NOT NULL,
            tags TEXT,
            verified INTEGER DEFAULT 0,
            media TEXT,
            created_at TEXT,
            user_id INTEGER
        )
    """)

    columns = [
        row["name"]
        for row in connection.execute(
            "PRAGMA table_info(reviews)"
        ).fetchall()
    ]

    if "review_title" not in columns:
        connection.execute("""
            ALTER TABLE reviews
            ADD COLUMN review_title TEXT DEFAULT ''
        """)

    if "user_id" not in columns:
        connection.execute("""
            ALTER TABLE reviews
            ADD COLUMN user_id INTEGER
        """)

    connection.execute("""
        UPDATE reviews
        SET product_name = review_title
        WHERE (
            product_name IS NULL
            OR TRIM(product_name) = ''
            OR LOWER(TRIM(product_name)) = 'unknown product'
        )
        AND review_title IS NOT NULL
        AND TRIM(review_title) != ''
    """)


# CREATE CHAT TABLES
def create_chat_tables(connection):
    connection.execute("""
        CREATE TABLE IF NOT EXISTS conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user1_id INTEGER NOT NULL,
            user2_id INTEGER NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user1_id, user2_id),
            FOREIGN KEY(user1_id) REFERENCES users(id),
            FOREIGN KEY(user2_id) REFERENCES users(id)
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(conversation_id)
                REFERENCES conversations(id),
            FOREIGN KEY(sender_id) REFERENCES users(id)
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS demo_chats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            reviewer_name TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS demo_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id INTEGER NOT NULL,
            sender_id INTEGER NOT NULL,
            sender_name TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(chat_id) REFERENCES demo_chats(id),
            FOREIGN KEY(sender_id) REFERENCES users(id)
        )
    """)


# CREATE COMMUNITY TABLE
def create_community_table(connection):
    connection.execute("""
        CREATE TABLE IF NOT EXISTS community_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)


# HOME PAGE
@app.route("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


# OTHER HTML PAGES
@app.route("/<path:filename>")
def pages(filename):
    return send_from_directory(BASE_DIR, filename)


# BACKEND HEALTH
@app.route("/api/health")
def health():
    return jsonify({
        "message": "Backend is working successfully!"
    })


# USER REGISTRATION WITH OTP
@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    name = str(data.get("name") or "").strip()
    email = str(data.get("email") or "").strip().lower()
    mobile = str(data.get("mobile") or "").strip()
    password = data.get("password", "")

    if not name or not email or not password:
        return jsonify({
            "message": "Please fill all required fields"
        }), 400

    if "@" not in email or "." not in email.rsplit("@", 1)[-1]:
        return jsonify({
            "message": "Please enter a valid email address"
        }), 400

    if not isinstance(password, str) or len(password) < 8:
        return jsonify({
            "message": "Password must have at least 8 characters"
        }), 400

    connection = connect_db()

    try:
        create_email_verification_tables(connection)

        existing = connection.execute("""
            SELECT id FROM users WHERE email = ?
        """, (email,)).fetchone()

        if existing:
            return jsonify({
                "message": "Email already registered"
            }), 409

        otp = str(secrets.randbelow(900000) + 100000)
        now = datetime.now(timezone.utc)
        expiry = now + timedelta(minutes=5)

        hashed_password = generate_password_hash(password)

        connection.execute("""
            INSERT INTO users (
                name, email, mobile, password, email_verified
            )
            VALUES (?, ?, ?, ?, 0)
        """, (
            name, email, mobile, hashed_password
        ))

        connection.execute("""
            INSERT OR REPLACE INTO email_otps (
                email, otp_hash, expires_at, attempts, last_sent
            )
            VALUES (?, ?, ?, 0, ?)
        """, (
            email, hash_otp(otp), expiry.isoformat(),
            now.isoformat()
        ))

        connection.commit()

        try:
            send_otp_email(email, otp)
        except Exception as error:
            app.logger.error("OTP email sending failed: %s", error)

            return jsonify({
                "message": (
                    "Account created, but OTP could not be sent. "
                    "Please check Gmail settings and try Resend OTP."
                ),
                "requires_verification": True,
                "email": email
            }), 503

        return jsonify({
            "message": "Registration successful! OTP sent to your email.",
            "email": email,
            "requires_verification": True
        }), 201

    except sqlite3.IntegrityError:
        connection.rollback()
        return jsonify({
            "message": "Email already registered"
        }), 409

    finally:
        connection.close()


# VERIFY EMAIL OTP
@app.route("/api/verify-otp", methods=["POST"])
def verify_otp():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email") or "").strip().lower()
    otp = str(data.get("otp") or "").strip()

    if not email or not otp:
        return jsonify({
            "message": "Please enter your email and OTP"
        }), 400

    connection = connect_db()

    try:
        create_email_verification_tables(connection)

        user = connection.execute("""
            SELECT id, email_verified
            FROM users
            WHERE email = ?
        """, (email,)).fetchone()

        if not user:
            return jsonify({
                "message": "Account not found"
            }), 404

        if user["email_verified"]:
            return jsonify({
                "message": "Email is already verified"
            }), 200

        record = connection.execute("""
            SELECT * FROM email_otps WHERE email = ?
        """, (email,)).fetchone()

        if not record:
            return jsonify({
                "message": "OTP not found. Please request a new OTP."
            }), 400

        if record["attempts"] >= 5:
            return jsonify({
                "message": "Too many incorrect attempts. Please request a new OTP."
            }), 429

        expiry = datetime.fromisoformat(record["expires_at"])

        if datetime.now(timezone.utc) > expiry:
            return jsonify({
                "message": "OTP expired. Please request a new OTP."
            }), 400

        if not hmac.compare_digest(
            record["otp_hash"],
            hash_otp(otp)
        ):
            connection.execute("""
                UPDATE email_otps
                SET attempts = attempts + 1
                WHERE email = ?
            """, (email,))
            connection.commit()

            return jsonify({
                "message": "Incorrect OTP"
            }), 400

        connection.execute("""
            UPDATE users SET email_verified = 1 WHERE email = ?
        """, (email,))

        connection.execute("""
            DELETE FROM email_otps WHERE email = ?
        """, (email,))

        connection.commit()

        return jsonify({
            "message": "Email verified successfully!",
            "email_verified": True
        }), 200

    finally:
        connection.close()


# RESEND OTP
@app.route("/api/resend-otp", methods=["POST"])
def resend_otp():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()

    if not email:
        return jsonify({
            "message": "Email is required"
        }), 400

    connection = connect_db()

    try:
        create_email_verification_tables(connection)

        user = connection.execute("""
            SELECT email_verified FROM users WHERE email = ?
        """, (email,)).fetchone()

        if not user:
            return jsonify({
                "message": "Account not found"
            }), 404

        if user["email_verified"]:
            return jsonify({
                "message": "Email is already verified"
            }), 400

        old_otp = connection.execute("""
            SELECT last_sent FROM email_otps WHERE email = ?
        """, (email,)).fetchone()

        now = datetime.now(timezone.utc)

        if old_otp:
            last_sent = datetime.fromisoformat(old_otp["last_sent"])

            if now - last_sent < timedelta(seconds=60):
                return jsonify({
                    "message": "Please wait 60 seconds before requesting another OTP."
                }), 429

        otp = str(secrets.randbelow(900000) + 100000)
        expiry = now + timedelta(minutes=5)

        connection.execute("""
            INSERT OR REPLACE INTO email_otps (
                email, otp_hash, expires_at, attempts, last_sent
            )
            VALUES (?, ?, ?, 0, ?)
        """, (
            email, hash_otp(otp), expiry.isoformat(),
            now.isoformat()
        ))

        connection.commit()

        try:
            send_otp_email(email, otp)
        except Exception as error:
            app.logger.error("Resend OTP failed: %s", error)

            return jsonify({
                "message": "Could not send OTP. Please check Gmail settings."
            }), 503

        return jsonify({
            "message": "A new OTP has been sent to your email."
        }), 200

    finally:
        connection.close()


# USER LOGIN
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    email = str(data.get("email") or "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({
            "message": "Please enter email and password"
        }), 400

    connection = connect_db()

    try:
        create_email_verification_tables(connection)

        user = connection.execute("""
            SELECT id, name, email, password, email_verified
            FROM users
            WHERE email = ?
        """, (email,)).fetchone()

        if user and check_password_hash(user["password"], password):
            if not user["email_verified"]:
                return jsonify({
                    "message": "Please verify your email before logging in.",
                    "requires_verification": True,
                    "email": user["email"]
                }), 403

            session.clear()
            session["user_id"] = user["id"]

            return jsonify({
                "message": "Login successful!",
                "user": {
                    "id": user["id"],
                    "name": user["name"],
                    "email": user["email"],
                    "email_verified": True
                }
            }), 200

        return jsonify({
            "message": "Invalid email or password"
        }), 401

    finally:
        connection.close()


# CURRENT USER
@app.route("/api/me", methods=["GET"])
def current_user():
    connection = connect_db()

    try:
        create_email_verification_tables(connection)
        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login first"
            }), 401

        return jsonify({
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "email_verified": bool(user["email_verified"])
        })

    finally:
        connection.close()


# BACKEND TRUST SCORE
@app.route("/api/trust-score", methods=["GET"])
def trust_score():
    connection = connect_db()

    try:
        create_email_verification_tables(connection)
        create_reviews_table(connection)

        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login first"
            }), 401

        reviews = connection.execute("""
            SELECT review_title, review_text
            FROM reviews
            WHERE user_id = ?
        """, (user["id"],)).fetchall()

        verification_points = (
            10 if user["email_verified"] else 0
        )

        review_points = 0

        for review in reviews:
            title = (review["review_title"] or "").strip()
            description = (review["review_text"] or "").strip()

            points = 0

            if len(title) >= 3:
                points += 3

            if len(description) >= 10:
                points += 4

            if len(description) >= 30:
                points += 3

            review_points += points

        review_points = min(review_points, 90)
        total_score = verification_points + review_points

        return jsonify({
            "trust_score": total_score,
            "maximum_score": 100,
            "email_verification_points": verification_points,
            "review_activity_points": review_points,
            "total_reviews": len(reviews)
        }), 200

    finally:
        connection.close()


# LOGOUT
@app.route("/api/logout", methods=["POST"])
def logout():
    session.clear()

    return jsonify({
        "message": "Logged out successfully!"
    })


# ADMIN USERS
@app.route("/api/admin/users")
def admin_users():
    connection = connect_db()

    try:
        create_email_verification_tables(connection)

        users = connection.execute("""
            SELECT id, name, email, mobile, email_verified
            FROM users
            ORDER BY id DESC
        """).fetchall()

        return jsonify([
            dict(user) for user in users
        ])

    finally:
        connection.close()


# ADD NEW PRODUCT REVIEW
@app.route("/api/reviews", methods=["POST"])
def add_review():
    data = request.get_json(silent=True) or {}

    product_name = (
        data.get("product_name")
        or data.get("product")
        or data.get("productName")
        or ""
    )

    review_title = (
        data.get("review_title")
        or data.get("title")
        or ""
    )

    review_text = (
        data.get("review_text")
        or data.get("text")
        or data.get("description")
        or ""
    )

    product_name = str(product_name).strip()
    review_title = str(review_title).strip()
    review_text = str(review_text).strip()

    try:
        rating = int(data.get("rating", 0))
    except (ValueError, TypeError):
        rating = 0

    if not product_name:
        return jsonify({
            "message": "Please enter the product name"
        }), 400

    if not review_title:
        return jsonify({
            "message": "Please enter the review title"
        }), 400

    if not review_text:
        return jsonify({
            "message": "Please enter your review"
        }), 400

    if rating < 1 or rating > 5:
        return jsonify({
            "message": "Please select a valid rating"
        }), 400

    connection = connect_db()

    try:
        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login before submitting a review"
            }), 401

        create_reviews_table(connection)

        tags = data.get("tags", [])

        if isinstance(tags, str):
            tags = [
                tag.strip()
                for tag in tags.split(",")
                if tag.strip()
            ]

        if not isinstance(tags, list):
            tags = []

        media = data.get("media") or data.get("image") or None

        created_at = (
            data.get("date")
            or datetime.now().isoformat(timespec="seconds")
        )

        connection.execute("""
            INSERT INTO reviews (
                product_name, review_title, name, rating,
                review_text, tags, verified, media,
                created_at, user_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            product_name,
            review_title,
            user["name"],
            rating,
            review_text,
            json.dumps(tags),
            1 if data.get("verified") else 0,
            media,
            created_at,
            user["id"]
        ))

        connection.commit()

        return jsonify({
            "message": "Review submitted successfully!",
            "product_name": product_name
        }), 201

    finally:
        connection.close()


# GET ALL REVIEWS
@app.route("/api/reviews", methods=["GET"])
def get_reviews():
    product_name = request.args.get("product", "").strip()

    connection = connect_db()

    try:
        create_reviews_table(connection)

        if product_name:
            reviews = connection.execute("""
                SELECT reviews.*, users.name AS registered_name
                FROM reviews
                LEFT JOIN users ON reviews.user_id = users.id
                WHERE LOWER(reviews.product_name) = LOWER(?)
                ORDER BY reviews.id DESC
            """, (product_name,)).fetchall()
        else:
            reviews = connection.execute("""
                SELECT reviews.*, users.name AS registered_name
                FROM reviews
                LEFT JOIN users ON reviews.user_id = users.id
                ORDER BY reviews.id DESC
            """).fetchall()

        result = []

        for review in reviews:
            item = dict(review)

            item["name"] = (
                item["registered_name"]
                or item["name"]
                or "Customer"
            )

            try:
                item["tags"] = json.loads(item["tags"] or "[]")
            except (ValueError, TypeError):
                item["tags"] = []

            if not isinstance(item["tags"], list):
                item["tags"] = []

            item["verified"] = bool(item["verified"])
            result.append(item)

        return jsonify(result)

    finally:
        connection.close()


# DELETE ONE OF YOUR OWN REVIEWS
@app.route("/api/reviews/<int:review_id>", methods=["DELETE"])
def delete_review(review_id):
    connection = connect_db()

    try:
        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login first"
            }), 401

        review = connection.execute("""
            SELECT id FROM reviews
            WHERE id = ? AND user_id = ?
        """, (review_id, user["id"])).fetchone()

        if not review:
            return jsonify({
                "message": "Review not found or you cannot delete this review"
            }), 404

        connection.execute("""
            DELETE FROM reviews
            WHERE id = ? AND user_id = ?
        """, (review_id, user["id"]))

        connection.commit()

        return jsonify({
            "message": "Your review was deleted successfully!"
        })

    finally:
        connection.close()


# ADD COMMUNITY POST
@app.route("/api/community/posts", methods=["POST"])
def add_community_post():
    data = request.get_json(silent=True) or {}

    message = data.get("message", "")

    if not isinstance(message, str):
        return jsonify({
            "message": "Invalid message"
        }), 400

    message = message.strip()

    if not message:
        return jsonify({
            "message": "Please enter a message"
        }), 400

    if len(message) > 1000:
        return jsonify({
            "message": "Message cannot exceed 1000 characters"
        }), 400

    connection = connect_db()

    try:
        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login before posting"
            }), 401

        create_community_table(connection)

        created_at = datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        )

        cursor = connection.execute("""
            INSERT INTO community_posts (
                user_id, message, created_at
            )
            VALUES (?, ?, ?)
        """, (
            user["id"],
            message,
            created_at
        ))

        connection.commit()

        return jsonify({
            "message": "Community post published successfully!",
            "post_id": cursor.lastrowid,
            "name": user["name"],
            "post": message,
            "created_at": created_at
        }), 201

    finally:
        connection.close()


# GET ALL COMMUNITY POSTS
@app.route("/api/community/posts", methods=["GET"])
def get_community_posts():
    connection = connect_db()

    try:
        create_community_table(connection)

        posts = connection.execute("""
            SELECT
                community_posts.id,
                community_posts.user_id,
                users.name,
                community_posts.message,
                community_posts.created_at
            FROM community_posts
            JOIN users
                ON community_posts.user_id = users.id
            ORDER BY community_posts.id DESC
        """).fetchall()

        return jsonify([
            dict(post) for post in posts
        ]), 200

    finally:
        connection.close()


# START A BRAND-NEW DEMO CHAT
@app.route("/api/chat/start", methods=["POST"])
def start_chat():
    data = request.get_json(silent=True) or {}

    try:
        review_id = int(data.get("review_id", 0))
    except (ValueError, TypeError):
        review_id = 0

    if review_id <= 0:
        return jsonify({
            "message": "Invalid review ID"
        }), 400

    connection = connect_db()

    try:
        create_reviews_table(connection)
        create_chat_tables(connection)

        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login to start chatting"
            }), 401

        review = connection.execute("""
            SELECT reviews.id, reviews.user_id, reviews.name,
                   users.name AS registered_name
            FROM reviews
            LEFT JOIN users ON reviews.user_id = users.id
            WHERE reviews.id = ?
        """, (review_id,)).fetchone()

        if not review:
            return jsonify({
                "message": "Review not found"
            }), 404

        reviewer_name = (
            review["registered_name"]
            or review["name"]
            or "Customer"
        )

        cursor = connection.execute("""
            INSERT INTO demo_chats (user_id, reviewer_name)
            VALUES (?, ?)
        """, (user["id"], reviewer_name))

        new_chat_id = cursor.lastrowid
        connection.commit()

        return jsonify({
            "message": "New chat opened successfully",
            "conversation_id": new_chat_id,
            "reviewer_id": review["user_id"],
            "reviewer_name": reviewer_name
        }), 201

    finally:
        connection.close()


# GET MY OLD CONVERSATIONS
@app.route("/api/chat/conversations", methods=["GET"])
def get_conversations():
    connection = connect_db()

    try:
        create_chat_tables(connection)
        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login first"
            }), 401

        conversations = connection.execute("""
            SELECT
                c.id,
                CASE
                    WHEN c.user1_id = ? THEN u2.id
                    ELSE u1.id
                END AS other_user_id,
                CASE
                    WHEN c.user1_id = ? THEN u2.name
                    ELSE u1.name
                END AS other_user_name
            FROM conversations c
            JOIN users u1 ON c.user1_id = u1.id
            JOIN users u2 ON c.user2_id = u2.id
            WHERE c.user1_id = ? OR c.user2_id = ?
            ORDER BY c.id DESC
        """, (
            user["id"], user["id"],
            user["id"], user["id"]
        )).fetchall()

        return jsonify([
            dict(item) for item in conversations
        ])

    finally:
        connection.close()


# GET OR SEND MESSAGES IN NEW DEMO CHAT
@app.route("/api/chat/messages/<int:conversation_id>", methods=["GET", "POST"])
def chat_messages(conversation_id):
    connection = connect_db()

    try:
        create_chat_tables(connection)
        user = get_logged_in_user(connection)

        if not user:
            return jsonify({
                "message": "Please login first"
            }), 401

        chat = connection.execute("""
            SELECT id, user_id, reviewer_name
            FROM demo_chats
            WHERE id = ? AND user_id = ?
        """, (conversation_id, user["id"])).fetchone()

        if not chat:
            return jsonify({
                "message": "Chat not found or access denied"
            }), 404

        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            message = data.get("message", "")

            if not isinstance(message, str):
                return jsonify({
                    "message": "Invalid message"
                }), 400

            message = message.strip()

            if not message:
                return jsonify({
                    "message": "Message cannot be empty"
                }), 400

            if len(message) > 5000:
                return jsonify({
                    "message": "Message is too long"
                }), 400

            connection.execute("""
                INSERT INTO demo_messages (
                    chat_id, sender_id, sender_name, message
                )
                VALUES (?, ?, ?, ?)
            """, (
                conversation_id,
                user["id"],
                user["name"],
                message
            ))

            connection.commit()

            return jsonify({
                "message": "Message sent successfully!"
            }), 201

        messages = connection.execute("""
            SELECT id, sender_id, sender_name, message, created_at
            FROM demo_messages
            WHERE chat_id = ?
            ORDER BY id ASC
        """, (conversation_id,)).fetchall()

        return jsonify([
            dict(item) for item in messages
        ])

    finally:
        connection.close()


# RUN APPLICATION
if __name__ == "__main__":
    connection = connect_db()

    try:
        create_reviews_table(connection)
        create_chat_tables(connection)
        create_email_verification_tables(connection)
        create_community_table(connection)
        connection.commit()
    finally:
        connection.close()

    app.run(debug=True)
