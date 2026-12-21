"""Module 6 - Cybersecurity Quiz (20 questions, 4 options each)."""

from __future__ import annotations

import random

import streamlit as st

from utils.helpers import page_header

# (question, [4 options], correct_index, explanation)
QUESTIONS = [
    ("An SMS from your 'bank' says your account will be blocked in 1 hour unless you click a link. What should you do?",
     ["Click quickly to avoid being blocked", "Reply with your card number", "Ignore the link and contact the bank using its official number", "Forward it to all your friends"],
     2, "Urgency is a classic phishing tactic. Always verify through the official website, app or phone number."),
    ("Which of these is the strongest password?",
     ["Password123", "Ahmed2004", "Blue-Tractor-Coffee-Rain-42!", "qwertyuiop"],
     2, "Long, unique passphrases are much harder to crack than short, predictable passwords."),
    ("Someone calls saying they are from IT support and asks for the code you just received by SMS. This is...",
     ["Normal security verification", "Social engineering - never share the code", "Safe if they know your name", "Required to keep your account active"],
     1, "No genuine support agent needs your one-time code. Hang up and contact the company yourself."),
    ("What does HTTPS in a web address guarantee?",
     ["The website is trustworthy", "The website is free from malware", "The connection is encrypted", "The owner is a registered business"],
     2, "HTTPS encrypts data in transit. Scammers also use HTTPS, so it does not prove a site is safe."),
    ("Which URL is most likely to be a phishing link imitating PayPal?",
     ["https://www.paypal.com/signin", "https://paypal.com/help", "https://paypal-secure-login.verify-now.top/signin", "https://www.paypal.com/us/home"],
     2, "The real domain is 'verify-now.top', not paypal.com. Attackers place brand names in front of their own domain."),
    ("What is ransomware?",
     ["Software that speeds up your PC", "Malware that locks your files and demands payment", "A type of firewall", "A password manager"],
     1, "Ransomware encrypts files and demands a ransom. Offline backups are the best defence."),
    ("What is the best protection against losing data to ransomware?",
     ["Paying the ransom quickly", "Regular offline or cloud backups", "Using the same password everywhere", "Turning off updates"],
     1, "Tested backups let you restore files without paying criminals."),
    ("Two-factor authentication (2FA) helps because...",
     ["It makes your password longer", "A stolen password alone is not enough to log in", "It hides your IP address", "It removes the need for any password"],
     1, "2FA requires a second proof, such as an app code, in addition to the password."),
    ("Which 2FA method is generally considered stronger?",
     ["SMS code", "Authenticator app or security key", "Security question like 'mother's name'", "Sharing the code with a friend as backup"],
     1, "Authenticator apps and hardware keys are harder to intercept than SMS codes."),
    ("You find a USB drive in the parking lot. What should you do?",
     ["Plug it in to find the owner", "Plug it into an old laptop", "Do not plug it in; hand it to security/IT", "Share its files online"],
     2, "Unknown USB drives can carry malware. Never plug them into your devices."),
    ("An e-mail shows the sender as 'Microsoft Support' but the address ends in @gmail.com. This is...",
     ["Normal for support teams", "A red flag for impersonation", "Proof the e-mail is real", "Only a problem on mobile"],
     1, "Large companies use their own domains. Display names are easy to fake."),
    ("What is 'social engineering'?",
     ["Building social media apps", "Manipulating people into revealing information or giving access", "Encrypting social networks", "A type of antivirus"],
     1, "Attackers exploit trust, fear and urgency rather than technical flaws."),
    ("Why should you use a different password for every account?",
     ["It is required by law", "A breach of one site will not expose your other accounts", "It makes websites load faster", "Passwords expire quickly"],
     1, "Reused passwords let attackers log in elsewhere (credential stuffing)."),
    ("What is a safe way to store many strong passwords?",
     ["A text file on the desktop", "A sticky note on the monitor", "A reputable password manager", "A message to yourself in chat"],
     2, "Password managers store unique passwords securely, protected by one strong master password."),
    ("You receive an unexpected attachment named 'Invoice.pdf.exe'. What does the name suggest?",
     ["A normal PDF", "A program disguised as a PDF", "A picture file", "A safe compressed file"],
     1, "The real extension is the last one (.exe). Double extensions are used to disguise malware."),
    ("Which is a good habit on public Wi-Fi?",
     ["Do online banking freely", "Avoid sensitive logins or use a trusted VPN", "Share files with strangers", "Disable your phone lock"],
     1, "Public networks can be monitored or spoofed. Avoid sensitive activity or protect it with a VPN."),
    ("Why are software updates important for security?",
     ["They only add new emojis", "They patch vulnerabilities attackers could exploit", "They delete your data", "They disable antivirus"],
     1, "Updates fix known security holes. Delaying them leaves doors open."),
    ("A website suddenly shows a pop-up: 'Your computer has a virus! Call this number.' You should...",
     ["Call immediately", "Close the page/browser and run a scan with your real antivirus", "Enter your card to remove the virus", "Download the suggested tool"],
     1, "This is a tech-support scam. Real warnings do not come from random web pop-ups."),
    ("Which app permission request is suspicious for a simple flashlight app?",
     ["Access to the camera flash", "Access to contacts and SMS messages", "Permission to turn on the torch", "Permission to vibrate"],
     1, "Apps should only request permissions needed for their function. Deny unnecessary access."),
    ("You think your account has been hacked. What is the best FIRST step?",
     ["Ignore it", "Change the password from a clean device and enable 2FA, then check recovery settings", "Post about it publicly with your password", "Create a new e-mail and forget the old one"],
     1, "Secure the account quickly, review recent activity and recovery options, and warn your contacts if needed."),
    ("What does the 'link text vs. real link' trick mean in phishing e-mails?",
     ["The link is always shortened", "The visible text shows one address but the link goes to another", "The e-mail is encrypted", "The link works only on mobile"],
     1, "Hover over (or long-press) a link to preview the real destination before clicking."),
    ("Which statement about online privacy is TRUE?",
     ["Free apps never collect data", "Reviewing app permissions and privacy settings reduces your exposure", "Private browsing makes you anonymous everywhere", "Deleting an app deletes all data stored about you"],
     1, "Private mode only avoids local history. Limiting permissions and sharing is what protects your data."),
]


def _new_quiz() -> None:
    order = list(range(len(QUESTIONS)))
    random.shuffle(order)
    st.session_state["quiz"] = {"order": order, "index": 0, "score": 0, "answered": False,
                                "last_choice": None, "results": []}


def render() -> None:
    page_header("Cybersecurity Quiz",
                f"{len(QUESTIONS)} multiple-choice questions on phishing, passwords, URLs, malware, privacy and safe browsing.")
    if "quiz" not in st.session_state:
        _new_quiz()
    quiz = st.session_state["quiz"]
    total = len(quiz["order"])

    if quiz["index"] >= total:
        _render_results(quiz, total)
        return

    q_text, options, correct, explanation = QUESTIONS[quiz["order"][quiz["index"]]]
    st.progress(quiz["index"] / total, text=f"Question {quiz['index'] + 1} of {total}   |   Score: {quiz['score']}")
    st.markdown(f'<div class="cs-card"><h4>{q_text}</h4></div>', unsafe_allow_html=True)

    choice = st.radio("Choose one answer", options, index=None, key=f"quiz_radio_{quiz['index']}",
                      disabled=quiz["answered"])

    if not quiz["answered"]:
        if st.button("Submit answer", type="primary", key=f"quiz_submit_{quiz['index']}"):
            if choice is None:
                st.warning("Please select an answer first.")
            else:
                picked = options.index(choice)
                quiz["answered"], quiz["last_choice"] = True, picked
                if picked == correct:
                    quiz["score"] += 1
                quiz["results"].append((q_text, options[picked], options[correct], picked == correct))
                st.rerun()
    else:
        picked = quiz["last_choice"]
        if picked == correct:
            st.success(f"✅ Correct! {explanation}")
        else:
            st.error(f"❌ Not quite. The correct answer is: **{options[correct]}**\n\n{explanation}")
        label = "Next question ➜" if quiz["index"] + 1 < total else "See my results 🏁"
        if st.button(label, type="primary", key=f"quiz_next_{quiz['index']}"):
            quiz["index"] += 1
            quiz["answered"], quiz["last_choice"] = False, None
            st.rerun()


def _render_results(quiz: dict, total: int) -> None:
    score = quiz["score"]
    pct = round(score / total * 100)
    st.progress(1.0, text="Quiz complete")
    st.markdown(f'<div class="risk-box"><div class="small-muted">FINAL SCORE</div>'
                f'<div class="risk-score">{score} / {total} <span class="small-muted">({pct}%)</span></div></div>',
                unsafe_allow_html=True)
    if pct >= 90:
        st.success("🏆 Outstanding! You think like a security professional. Share your knowledge with friends and family.")
    elif pct >= 70:
        st.success("👏 Great job! You have solid awareness. Review the missed questions below to close the gaps.")
    elif pct >= 50:
        st.warning("🙂 Good start. Revisit the Learning Center lessons on phishing, passwords and 2FA, then try again.")
    else:
        st.error("📚 Keep learning! Work through the Learning Center and retake the quiz - you will improve quickly.")

    missed = [r for r in quiz["results"] if not r[3]]
    if missed:
        with st.expander(f"Review {len(missed)} missed question(s)"):
            for q_text, yours, right, _ in missed:
                st.markdown(f"**{q_text}**\n\n- Your answer: {yours}\n- Correct answer: {right}")
    if st.button("🔄 Restart quiz", type="primary", key="quiz_restart"):
        for key in [k for k in st.session_state if k.startswith("quiz_radio_")]:
            del st.session_state[key]
        _new_quiz()
        st.rerun()
