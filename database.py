
import sqlite3

def connect_db():
    connection = sqlite3.connect("database.db")
    return connection


def create_tables():
    connection = connect_db()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            mobile TEXT,
            password TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


if __name__ == "__main__":
    create_tables()
    print("Database created successfully!")

import sqlite3

connection = sqlite3.connect("database.db")

columns = connection.execute(
    "PRAGMA table_info(users)"
).fetchall()

column_names = [column[1] for column in columns]

if "mobile" not in column_names:
    connection.execute(
        "ALTER TABLE users ADD COLUMN mobile TEXT"
    )
    print("Mobile column added successfully!")

else:
    print("Mobile column already exists!")

connection.commit()
connection.close()

