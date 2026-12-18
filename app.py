

import streamlit as st
import streamlit.components.v1 as components
import io
import wave
import math
import struct
import base64

from database import (
    initialize_database,
    save_analysis,
    get_analysis_history,
    delete_analysis_history
)
from agents import phishguard_app
from gemini_agent import analyze_with_gemini, analyze_screenshot


# Generate continuous fire-alarm style sound
def generate_alarm():

    sample_rate = 44100
    duration = 2.0
    buffer = io.BytesIO()

    with wave.open(buffer, "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(sample_rate)

        frames = bytearray()

        for i in range(int(sample_rate * duration)):

            t = i / sample_rate

            frequency = 950 if int(t / 0.3) % 2 == 0 else 650

            pulse = 0.75 + 0.25 * math.sin(2 * math.pi * 4 * t)

            sample = int(
                26000 * pulse *
                math.sin(2 * math.pi * frequency * t)
            )

            frames.extend(struct.pack("<h", sample))

        wav.writeframes(frames)

    return base64.b64encode(buffer.getvalue()).decode()


# Page settings
st.set_page_config(
    page_title="PhishGuard",
    page_icon="🛡️",
    layout="centered"
)


# Initialize database
initialize_database()


# Session state
if "result" not in st.session_state:
    st.session_state.result = None


# Styling
st.markdown("""
<style>

.stApp {
    background-color: #101820;
}

.main-title {
    text-align: center;
    font-size: 48px;
    font-weight: 900;
    color: white;
}

.subtitle {
    text-align: center;
    color: #aab7c4;
    font-size: 17px;
}

.safe-box {
    background: #073b25;
    border: 2px solid #16c784;
    border-radius: 18px;
    padding: 30px 15px;
    text-align: center;
}

.safe-title {
    color: #22e69a;
    font-size: 55px;
    font-weight: 1000;
}

.safe-message {
    color: white;
    font-size: 23px;
    font-weight: bold;
}

.danger-box {
    background: #350808;
    border: 3px solid #ff1616;
    border-radius: 18px;
    padding: 35px 10px;
    text-align: center;
    animation: danger 0.8s infinite alternate;
}

.danger-title {
    color: #ff1717;
    font-size: 65px;
    font-weight: 1000;
}

.danger-message {
    color: white;
    font-size: 30px;
    font-weight: 900;
}

.warning-box {
    background: #3c3008;
    border: 2px solid #ffbd32;
    border-radius: 18px;
    padding: 30px 15px;
    text-align: center;
}

.warning-title {
    color: #ffc342;
    font-size: 48px;
    font-weight: 900;
}

@keyframes danger {
    from { border-color: #ff1717; }
    to { border-color: #800000; }
}

</style>
""", unsafe_allow_html=True)


# Header
st.markdown(
    '<div class="main-title">🛡️ PhishGuard</div>',
    unsafe_allow_html=True
)

st.markdown(
    '<div class="subtitle">AI-Powered Security System</div>',
    unsafe_allow_html=True
)

st.divider()


# Message input
message = st.text_area(
    "Enter your message:",
    placeholder="Paste your message here...",
    height=150,
    key="message"
)

sender_name = st.text_input(
    "Sender Name",
    placeholder="e.g. PayPal Support"
)

sender_email = st.text_input(
    "Sender Email",
    placeholder="e.g. support@example.com"
)


# Screenshot Upload
st.divider()

st.subheader("📸 Screenshot Analysis")

uploaded_image = st.file_uploader(
    "Upload a screenshot",
    type=["png", "jpg", "jpeg"]
)


# Analyze Button
if st.button("🔍 ANALYZE", use_container_width=True):

    if message.strip() or uploaded_image is not None:

        st.session_state.result = None

        # Message Analysis
        if message.strip():

            initial_state = {
                "message": message,
                "sender_name": sender_name,
                "sender_email": sender_email
            }

            workflow_result = phishguard_app.invoke(initial_state)

            st.session_state.result = workflow_result["final_result"]

            gemini_explanation = analyze_with_gemini(message)

            st.session_state.result["gemini_explanation"] = gemini_explanation

            st.session_state.result["url_analysis"] = workflow_result["url_result"]

            st.session_state.result["sender_analysis"] = workflow_result["sender_result"]

        # Screenshot Analysis
        if uploaded_image is not None:

            screenshot_explanation = analyze_screenshot(uploaded_image)

            if st.session_state.result is None:

                st.session_state.result = {
                    "score": 0,
                    "level": "Screenshot Analysis",
                    "reasons": [],
                    "breakdown": {}
                }

            st.session_state.result["screenshot_explanation"] = screenshot_explanation

        # Save analysis to database
        if st.session_state.result is not None:

            try:
                save_analysis(
                    message,
                    sender_name,
                    sender_email,
                    st.session_state.result
                )

                st.toast("Analysis saved successfully!")

            except Exception as e:
                st.error(f"Could not save analysis: {e}")

    else:
        st.session_state.result = None
        st.warning("Enter a message or upload a screenshot.")


# Display Results
result = st.session_state.result

if result:

    st.divider()

    # Gemini Message Explanation
    if "gemini_explanation" in result:

        st.subheader("🤖 AI Security Explanation")

        st.write(result["gemini_explanation"])

    # Screenshot Explanation
    if "screenshot_explanation" in result:

        st.subheader("📸 Screenshot Security Explanation")

        st.write(result["screenshot_explanation"])

    # URL Analysis Results
    if "url_analysis" in result:

        url_result = result["url_analysis"]

        st.subheader("URL Security Analysis")

        if url_result["found"]:

            for item in url_result["urls"]:

                st.write("🔗", item["url"])

                st.write(f"URL Risk Score: {item['score']}/100")

                for reason in item["reasons"]:
                    st.write("•", reason)

        else:
            st.success("No links found. URL analysis skipped.")

    # Sender Analysis Results
    if "sender_analysis" in result:

        sender_result = result["sender_analysis"]

        st.subheader("Sender Security Analysis")

        st.write(f"Sender Risk Score: {sender_result['score']}/100")

        for reason in sender_result["reasons"]:
            st.write("•", reason)

    # Final Security Result
    if result["level"] != "Screenshot Analysis":

        score = result["score"]
        level = result["level"]

        st.divider()

        # HIGH RISK
        if level == "High Risk":

            st.markdown("""
            <div class="danger-box">
                <div class="danger-title">⚠ DANGER!</div>
                <div class="danger-message">
                    YOU ARE IN DANGER!
                </div>
            </div>
            """, unsafe_allow_html=True)

            st.markdown(
                f"<h3 style='text-align:center;color:#ff4444'>"
                f"HIGH RISK — {score}/100</h3>",
                unsafe_allow_html=True
            )

            alarm = generate_alarm()

            components.html(f"""
            <audio autoplay loop
                src="data:audio/wav;base64,{alarm}"
                style="display:none">
            </audio>
            """, height=0)

        # SUSPICIOUS
        elif level == "Suspicious":

            st.markdown("""
            <div class="warning-box">
                <div class="warning-title">⚠ WARNING</div>
                <div style="color:white;font-size:22px">
                    SUSPICIOUS MESSAGE
                </div>
            </div>
            """, unsafe_allow_html=True)

            st.markdown(
                f"<h4 style='text-align:center;color:#ffc342'>"
                f"Risk Score: {score}/100</h4>",
                unsafe_allow_html=True
            )

        # SAFE
        else:

            st.markdown("""
            <div class="safe-box">
                <div class="safe-title">✓ SAFE</div>
                <div class="safe-message">
                   Take your time, enjoy your coffee. You're safe. ☕💚
                </div>
            </div>
            """, unsafe_allow_html=True)

# Analysis History
st.divider()

st.subheader("📋 Analysis History")

history = get_analysis_history()

if history:

    st.write(f"Total Analyses: {len(history)}")

    for record in history:

        with st.expander(
            f"#{record['id']} | {record['risk_level']} | {record['created_at']}"
        ):

            st.write("**Message:**")
            st.write(record["message"] or "Screenshot only")

            st.write("**Sender Name:**", record["sender_name"] or "Not provided")
            st.write("**Sender Email:**", record["sender_email"] or "Not provided")

            st.write("**Risk Score:**", record["risk_score"])
            st.write("**Risk Level:**", record["risk_level"])

            if record["message_explanation"]:
                st.write("**AI Explanation:**")
                st.write(record["message_explanation"])

            if record["screenshot_explanation"]:
                st.write("**Screenshot Explanation:**")
                st.write(record["screenshot_explanation"])

            if record["url_analysis"]:
                st.write("**URL Analysis:**")
                st.json(record["url_analysis"])

            if record["sender_analysis"]:
                st.write("**Sender Analysis:**")
                st.json(record["sender_analysis"])

    st.divider()

    if st.button("🗑️ DELETE ALL HISTORY", use_container_width=True):

        st.session_state.confirm_delete = True

    if st.session_state.get("confirm_delete", False):

        st.warning("Are you sure you want to delete all analysis history?")

        col1, col2 = st.columns(2)

        with col1:
            if st.button("YES, DELETE", use_container_width=True):

                delete_analysis_history()
                st.session_state.confirm_delete = False
                st.rerun()

        with col2:
            if st.button("CANCEL", use_container_width=True):

                st.session_state.confirm_delete = False
                st.rerun()

else:

    st.info("No analysis history available yet.")

