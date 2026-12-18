
import sqlite3
import json
import re
from datetime import datetime

DATABASE_NAME = "phishguard.db"


# Hide sensitive information before saving
def sanitize_message(message):

    if not message:
        return ""

    # Hide passwords
    message = re.sub(
        r'(?i)(password|passcode|كلمة المرور|كلمة السر)\s*[:=]?\s*\S+',
        r'\1: [REDACTED]',
        message
    )

    # Hide OTP and verification codes
    message = re.sub(
        r'(?i)(OTP|verification code|security code|رمز التحقق|كود التحقق)\s*[:=]?\s*\d+',
        r'\1: [REDACTED]',
        message
    )

    # Hide long number sequences (possible card/account numbers)
    message = re.sub(
        r'\b(?:\d[ -]?){8,19}\b',
        '[REDACTED NUMBER]',
        message
    )

    return message


# Create database and table
def initialize_database():

    connection = sqlite3.connect(DATABASE_NAME)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message TEXT,
                sender_name TEXT,
                sender_email TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                message_explanation TEXT,
                screenshot_explanation TEXT,
                url_analysis TEXT,
                sender_analysis TEXT,
                created_at TEXT
            )
        """)

        connection.commit()

    finally:
        connection.close()


# Save analysis result
def save_analysis(message, sender_name, sender_email, result):

    safe_message = sanitize_message(message)

    connection = sqlite3.connect(DATABASE_NAME)

    try:
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO analysis_history (
                message,
                sender_name,
                sender_email,
                risk_score,
                risk_level,
                message_explanation,
                screenshot_explanation,
                url_analysis,
                sender_analysis,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            safe_message,
            sender_name,
            sender_email,
            result.get("score"),
            result.get("level"),
            result.get("gemini_explanation"),
            result.get("screenshot_explanation"),
            json.dumps(result.get("url_analysis", {}), ensure_ascii=False),
            json.dumps(result.get("sender_analysis", {}), ensure_ascii=False),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        connection.commit()

    finally:
        connection.close()

# Get previous analysis records
def get_analysis_history():

    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT *
            FROM analysis_history
            ORDER BY id DESC
        """)

        records = cursor.fetchall()

        return [dict(record) for record in records]

    finally:
        connection.close()


# Delete all analysis records
def delete_analysis_history():

    connection = sqlite3.connect(DATABASE_NAME)

    try:
        cursor = connection.cursor()

        cursor.execute("DELETE FROM analysis_history")

        connection.commit()

    finally:
        connection.close()
