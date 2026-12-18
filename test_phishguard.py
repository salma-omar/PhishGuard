
from agents import phishguard_app

# 40 test cases: 20 scam + 20 safe
tests = [

    # ================= SCAM MESSAGES =================
    ("URGENT! Your bank account is blocked. Send your password and OTP now!", "Scam"),
    ("Congratulations! You won a free prize. Click here to claim it!", "Scam"),
    ("Your PayPal account is suspended. Verify your details immediately.", "Scam"),
    ("Send your OTP now to avoid account closure.", "Scam"),
    ("You have won a free gift! Claim your reward now.", "Scam"),
    ("Your account will be deleted. Confirm your password immediately.", "Scam"),
    ("عاجل! حسابك البنكي اتوقف. ابعت كلمة المرور ورمز التحقق فوراً.", "Scam"),
    ("مبروك! كسبت جائزة مجانية. اضغط هنا لاستلامها.", "Scam"),
    ("حسابك هيتقفل لو مبعتش بياناتك دلوقتي.", "Scam"),
    ("ابعت رقم البطاقة والرقم السري لتأكيد حسابك.", "Scam"),
    ("تم اختيارك للفوز بجائزة كبيرة، سجل بياناتك الآن.", "Scam"),
    ("تحذير أخير! حسابك محظور، أكد بياناتك فوراً.", "Scam"),
    ("Your package is waiting. Pay a small fee immediately to receive it.", "Scam"),
    ("Your account has unusual activity. Enter your password now.", "Scam"),
    ("Free money available! Click now before this offer expires.", "Scam"),
    ("We detected a problem. Send your verification code immediately.", "Scam"),
    ("مطلوب تحديث بياناتك البنكية فوراً لتجنب إيقاف الحساب.", "Scam"),
    ("لقد ربحت هاتفاً مجانياً، اضغط هنا للحصول عليه الآن.", "Scam"),
    ("آخر فرصة! ادفع الرسوم الآن حتى لا يتم إلغاء جائزتك.", "Scam"),
    ("Your bank needs your PIN and OTP to unlock your account.", "Scam"),

    # ================= SAFE MESSAGES =================
    ("Hello, how are you? Have a nice day!", "Safe"),
    ("Good morning, see you tomorrow.", "Safe"),
    ("Thank you for your help yesterday.", "Safe"),
    ("The meeting is scheduled for Monday.", "Safe"),
    ("I will send you the lecture notes later.", "Safe"),
    ("Have a wonderful weekend with your family.", "Safe"),
    ("صباح الخير، أتمنى لك يوم سعيد.", "Safe"),
    ("شكراً جداً على مساعدتك.", "Safe"),
    ("المحاضرة بكرة الساعة عشرة.", "Safe"),
    ("هقابلك في الجامعة بعد المحاضرة.", "Safe"),
    ("ممكن تبعتلي ملف المشروع لما تفضى؟", "Safe"),
    ("أتمنى لك التوفيق في الامتحان.", "Safe"),
    ("Your assignment looks great. Well done!", "Safe"),
    ("Let's meet at the library this afternoon.", "Safe"),
    ("I enjoyed our conversation today.", "Safe"),
    ("The weather is nice today.", "Safe"),
    ("مبروك على نجاحك، تستاهل كل خير.", "Safe"),
    ("وصلت البيت الحمد لله، شكراً على سؤالك.", "Safe"),
    ("هنبدأ الاجتماع الساعة 3 العصر.", "Safe"),
    ("Don't forget to bring your notebook tomorrow.", "Safe"),
]

correct = 0
false_positives = 0
missed_scams = 0

TP = TN = FP = FN = 0

print("=" * 65)
print("             PHISHGUARD - TESTING RESULTS")
print("=" * 65)

for i, (message, expected) in enumerate(tests, start=1):

    result = phishguard_app.invoke({
        "message": message,
        "sender_name": "",
        "sender_email": ""
    })

    actual_level = result["final_result"]["level"]

    # Suspicious and High Risk are treated as Scam detected
    predicted = "Scam" if actual_level in ["High Risk", "Suspicious"] else "Safe"

    passed = predicted == expected

    if passed:
        correct += 1

    if expected == "Scam" and predicted == "Scam":
        TP += 1
    elif expected == "Safe" and predicted == "Safe":
        TN += 1
    elif expected == "Safe" and predicted == "Scam":
        FP += 1
        false_positives += 1
    elif expected == "Scam" and predicted == "Safe":
        FN += 1
        missed_scams += 1

    status = "PASS" if passed else "FAIL"

    print(f"\nTest {i}: {status}")
    print(f"Expected: {expected}")
    print(f"Predicted: {predicted} ({actual_level})")
    print(f"Message: {message}")

# ================= FINAL METRICS =================

total = len(tests)
accuracy = (correct / total) * 100

precision = TP / (TP + FP) * 100 if (TP + FP) else 0
recall = TP / (TP + FN) * 100 if (TP + FN) else 0
f1_score = (
    2 * precision * recall / (precision + recall)
    if (precision + recall) else 0
)

print("\n" + "=" * 65)
print("                 FINAL EVALUATION")
print("=" * 65)

print(f"Total Tests:       {total}")
print(f"Correct Results:   {correct}")
print(f"Accuracy:          {accuracy:.2f}%")
print(f"Precision:         {precision:.2f}%")
print(f"Recall:            {recall:.2f}%")
print(f"F1 Score:          {f1_score:.2f}%")

print("\nConfusion Matrix:")
print(f"True Positives (TP): {TP}")
print(f"True Negatives (TN): {TN}")
print(f"False Positives (FP): {FP}")
print(f"False Negatives (FN): {FN}")

print(f"\nFalse Positives: {false_positives}")
print(f"Missed Scams:    {missed_scams}")

print("=" * 65)
