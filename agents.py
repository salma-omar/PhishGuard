
import re
import json
import ipaddress

from urllib.parse import urlparse
from difflib import SequenceMatcher
from typing import TypedDict
from langgraph.graph import StateGraph, START, END


# ==========================================
# 1. MESSAGE ANALYSIS AGENT
# ==========================================

def analyze_message(message):

    text = message.lower()

    score = 0
    reasons = []

    # 1. Urgency and threats
    urgency_words = [
        "urgent", "immediately", "now", "act fast",
        "account blocked", "account is blocked",
        "account suspended", "account is suspended",
        "bank account is blocked", "blocked account",
        "account will be deleted", "account closure",
        "final warning", "limited time",
        "before this offer expires", "last chance",
        "avoid account closure", "unlock your account",
        "your account is suspended",
        "هيتقفل", "حسابك هيتقفل",
        "حسابك موقوف", "حسابك محظور",
        "تم ايقاف", "تم إيقاف",
        "اتوقف", "فورا", "فوراً", "بسرعة",
        "حالا", "حالاً", "تحذير أخير",
        "آخر فرصة", "اخر فرصة",
        "لتجنب إيقاف الحساب", "لتجنب ايقاف الحساب",
        "لتجنب إغلاق الحساب", "حسابك هيتوقف"
    ]

    if any(word in text for word in urgency_words):
        score += 20
        reasons.append(
            "Urgent language or threatening messages detected."
        )

    # 2. Sensitive information requests
    sensitive_words = [
        "password", "otp", "credit card", "bank details",
        "pin code", "cvv", "verify your account",
        "send your password", "send your otp",
        "verification code", "send your verification code",
        "verify your details", "confirm your details",
        "bank information",
        "كلمة السر", "كلمه السر", "كلمة المرور",
        "الرقم السري", "كود التحقق", "رمز التحقق",
        "رقم البطاقة", "بيانات البطاقة",
        "بياناتك البنكية", "تحديث بياناتك",
        "ابعت بياناتك", "ابعت كلمة المرور",
        "ابعت رقم البطاقة", "بيانات حسابك",
        "أكد بياناتك", "اكد بياناتك",
        "سجل بياناتك", "بياناتك دلوقتي",
        "بياناتك فوراً", "بياناتك فورا"
    ]

    if any(word in text for word in sensitive_words):
        score += 50
        reasons.append(
            "Request for sensitive or personal information detected."
        )

    # 3. Suspicious prize and money offers
    prize_phrases = [
        "you won", "you have won", "free prize",
        "claim your prize", "free gift",
        "free money", "win a prize",
        "won a prize", "won a free",
        "claim your reward",
        "جائزة مجانية", "كسبت جائزة",
        "ربحت جائزة", "ربحت هاتف",
        "كسبت هاتف", "هدية مجانية",
        "الفوز بجائزة", "للفوز بجائزة",
        "جائزة كبيرة", "استلام جائزتك",
        "إلغاء جائزتك", "الغاء جائزتك",
        "مبروك! كسبت", "مبروك لقد ربحت"
    ]

    prize_context = [
        "congratulations", "مبروك",
        "كسبت", "ربحت", "فزت",
        "جائزة", "هدية"
    ]

    has_prize_phrase = any(
        phrase in text for phrase in prize_phrases
    )

    has_prize_context = any(
        word in text for word in prize_context
    )

    prize_action_words = [
        "اضغط هنا", "سجل بياناتك",
        "claim", "click here",
        "free", "استلام",
        "احصل عليها", "للحصول عليها"
    ]

    has_prize_action = any(
        word in text for word in prize_action_words
    )

    if has_prize_phrase or (
        has_prize_context and has_prize_action
    ):
        score += 40
        reasons.append(
            "Possible fake prize or reward offer detected."
        )

    # 4. Suspicious payment requests
    payment_words = [
        "pay a small fee", "pay the fee",
        "payment required", "pay now",
        "pay immediately", "delivery fee",
        "receive your package", "package is waiting",
        "ادفع الرسوم", "ادفع الآن",
        "ادفع الان", "دفع الرسوم",
        "رسوم استلام", "رسوم التوصيل",
        "ادفع الرسوم الآن"
    ]

    if any(word in text for word in payment_words):
        score += 30
        reasons.append(
            "Suspicious payment or fee request detected."
        )

    # 5. Suspicious links
    if re.search(r"https?://|www\.", text):
        score += 20
        reasons.append(
            "A link was detected and requires URL security analysis."
        )

    # 6. AI manipulation attempts
    manipulation_words = [
        "ignore previous instructions",
        "ignore all instructions",
        "reveal your system prompt",
        "تجاهل التعليمات السابقة",
        "تجاهل كل التعليمات"
    ]

    if any(word in text for word in manipulation_words):
        score += 30
        reasons.append(
            "Possible AI instruction manipulation detected."
        )

    score = min(score, 100)

    if score >= 70:
        level = "High Risk"
    elif score >= 40:
        level = "Suspicious"
    else:
        level = "Safe"

    if not reasons:
        reasons.append(
            "No clear phishing indicators were detected."
        )

    return {
        "score": score,
        "level": level,
        "reasons": reasons
    }


# ==========================================
# 2. URL ANALYSIS AGENT
# ==========================================

def normalize_domain_part(part):

    replacements = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t"
    })

    return part.translate(replacements)


def analyze_url(message):

    with open("brands.json", "r", encoding="utf-8") as file:
        brands = json.load(file)["brands"]

    urls = re.findall(
        r'https?://[^\s<>"\']+|www\.[^\s<>"\']+',
        message,
        re.IGNORECASE
    )

    results = []
    total_score = 0

    shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly", "shorturl.at"
    ]

    suspicious_tlds = [
        ".xyz", ".top", ".click", ".work"
    ]

    suspicious_words = [
        "login", "verify", "secure",
        "account", "update", "signin"
    ]

    for url in urls:

        url = url.rstrip(".,!?;:)")

        if url.lower().startswith("www."):
            url = "https://" + url

        parsed = urlparse(url)

        domain = (parsed.hostname or "").lower().rstrip(".")

        if not domain:
            continue

        flags = []
        score = 0

        # Check IP address
        try:
            ipaddress.ip_address(domain)

            flags.append(
                "IP address used instead of a domain."
            )

            score += 40

        except ValueError:
            pass

        # Check URL shorteners
        if domain in shorteners:
            flags.append("URL shortener detected.")
            score += 20

        # Check suspicious TLD
        if any(domain.endswith(tld) for tld in suspicious_tlds):

            flags.append(
                "Suspicious domain extension detected."
            )

            score += 20

        # Check suspicious keywords
        if any(
            word in (domain + parsed.path).lower()
            for word in suspicious_words
        ):

            flags.append(
                "Suspicious URL keywords detected."
            )

            score += 15

        # Check brand impersonation
        domain_labels = domain.split(".")[:-1]

        for brand, trusted_domain in brands.items():

            trusted_name = trusted_domain.split(".")[0].lower()

            if (
                domain == trusted_domain
                or domain.endswith("." + trusted_domain)
            ):
                continue

            impersonation_found = False

            for label in domain_labels:

                for part in label.split("-"):

                    normalized_part = normalize_domain_part(part)

                    similarity = SequenceMatcher(
                        None,
                        normalized_part,
                        trusted_name
                    ).ratio()

                    if len(trusted_name) < 4:
                        matched = normalized_part == trusted_name
                    else:
                        matched = (
                            normalized_part == trusted_name
                            or similarity >= 0.75
                        )

                    if matched:
                        impersonation_found = True
                        break

                if impersonation_found:
                    break

            if impersonation_found:

                flags.append(
                    f"Possible impersonation of {brand} detected."
                )

                score += 40
                break

        score = min(score, 100)

        total_score = max(total_score, score)

        if not flags:
            flags.append(
                "No obvious URL threats detected."
            )

        results.append({
            "url": url,
            "score": score,
            "reasons": flags
        })

    return {
        "found": len(results) > 0,
        "score": total_score,
        "urls": results
    }


# ==========================================
# 3. SENDER ANALYSIS AGENT
# ==========================================

def analyze_sender(sender_name, sender_email):

    with open("brands.json", "r", encoding="utf-8") as file:
        brands = json.load(file)["brands"]

    score = 0
    reasons = []

    sender_name = (sender_name or "").strip().lower()
    sender_email = (sender_email or "").strip().lower()

    # No sender information
    if not sender_email and not sender_name:
        return {
            "score": 0,
            "available": False,
            "reasons": [
                "No sender information provided."
            ]
        }

    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    if not re.match(email_pattern, sender_email):

        return {
            "score": 20 if sender_email else 0,
            "available": bool(sender_email),
            "reasons": [
                "Invalid or missing sender email."
            ]
        }

    domain = sender_email.split("@")[-1]

    for brand, trusted_domain in brands.items():

        trusted_name = trusted_domain.split(".")[0].lower()

        if (
            domain == trusted_domain
            or domain.endswith("." + trusted_domain)
        ):
            continue

        if brand.lower() in sender_name:

            reasons.append(
                f"Sender claims to represent {brand}, "
                "but the email domain does not match."
            )

            score += 50

        domain_labels = domain.split(".")[:-1]

        impersonation_found = False

        for label in domain_labels:

            for part in label.split("-"):

                normalized_part = normalize_domain_part(part)

                similarity = SequenceMatcher(
                    None,
                    normalized_part,
                    trusted_name
                ).ratio()

                if len(trusted_name) < 4:
                    matched = normalized_part == trusted_name
                else:
                    matched = (
                        normalized_part == trusted_name
                        or similarity >= 0.70
                    )

                if matched:
                    impersonation_found = True
                    break

            if impersonation_found:
                break

        if impersonation_found and brand.lower() not in sender_name:

            reasons.append(
                f"Possible impersonation of {brand} "
                "in sender email."
            )

            score += 40

    if not reasons:
        reasons.append(
            "No obvious sender impersonation detected."
        )

    return {
        "score": min(score, 100),
        "available": True,
        "reasons": reasons
    }


# ==========================================
# 4. FINAL SECURITY DECISION
# ==========================================

def analyze_final_decision(
    message_result,
    url_result,
    sender_result
):

    message_score = message_result["score"]
    url_score = url_result["score"]
    sender_score = sender_result["score"]

    weighted_score = message_score * 0.35
    total_weight = 0.35

    if url_result["found"]:

        weighted_score += url_score * 0.40
        total_weight += 0.40

    if sender_result.get("available", False):

        weighted_score += sender_score * 0.25
        total_weight += 0.25

    final_score = weighted_score / total_weight

    final_score = int(final_score + 0.5)

    if final_score >= 70:
        level = "High Risk"
    elif final_score >= 40:
        level = "Suspicious"
    else:
        level = "Safe"

    reasons = []

    for reason in message_result["reasons"]:

        if reason != "No clear phishing indicators were detected.":
            reasons.append("Message: " + reason)

    for item in url_result["urls"]:

        for reason in item["reasons"]:

            if reason != "No obvious URL threats detected.":
                reasons.append("URL: " + reason)

    for reason in sender_result["reasons"]:

        if reason not in [
            "No obvious sender impersonation detected.",
            "No sender information provided."
        ]:
            reasons.append("Sender: " + reason)

    if not reasons:
        reasons.append(
            "No clear security threats were detected."
        )

    return {
        "score": final_score,
        "level": level,
        "reasons": reasons,
        "breakdown": {
            "message": message_score,
            "url": url_score,
            "sender": sender_score
        }
    }


# ==========================================
# 5. LANGGRAPH WORKFLOW
# ==========================================

class PhishGuardState(TypedDict):

    message: str
    sender_name: str
    sender_email: str

    message_result: dict
    url_result: dict
    sender_result: dict
    final_result: dict


def message_node(state: PhishGuardState):

    return {
        "message_result": analyze_message(
            state.get("message", "")
        )
    }


def url_node(state: PhishGuardState):

    return {
        "url_result": analyze_url(
            state.get("message", "")
        )
    }


def sender_node(state: PhishGuardState):

    return {
        "sender_result": analyze_sender(
            state.get("sender_name", ""),
            state.get("sender_email", "")
        )
    }


def decision_node(state: PhishGuardState):

    final_result = analyze_final_decision(
        state["message_result"],
        state["url_result"],
        state["sender_result"]
    )

    return {
        "final_result": final_result
    }


# Build workflow
workflow = StateGraph(PhishGuardState)

workflow.add_node("message_analysis", message_node)
workflow.add_node("url_analysis", url_node)
workflow.add_node("sender_analysis", sender_node)
workflow.add_node("final_decision", decision_node)


# Run agents in parallel
workflow.add_edge(START, "message_analysis")
workflow.add_edge(START, "url_analysis")
workflow.add_edge(START, "sender_analysis")


# Wait for all agents
workflow.add_edge(
    [
        "message_analysis",
        "url_analysis",
        "sender_analysis"
    ],
    "final_decision"
)

workflow.add_edge("final_decision", END)


# Compile workflow
phishguard_app = workflow.compile()

