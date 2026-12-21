"""Module 5 - Cybersecurity Learning Center (10 short lessons)."""

from __future__ import annotations

import streamlit as st

from utils.helpers import page_header

LESSONS = [
    {
        "title": "1. What is cybersecurity?",
        "definition": "Cybersecurity is the practice of protecting devices, accounts, networks and data from theft, damage or unauthorised access.",
        "example": "Your phone asks for a fingerprint, your bank sends a login alert and your laptop installs security updates automatically - these are everyday cybersecurity protections.",
        "signs": ["Unexpected login alerts or password-reset e-mails you did not request",
                  "Devices that suddenly slow down, overheat or show unknown apps",
                  "Contacts telling you they received strange messages from you"],
        "prevention": ["Keep your operating system and apps updated", "Use unique passwords and two-factor authentication",
                       "Install apps only from official stores", "Back up important files regularly"],
        "key_points": ["Security is about people and habits, not only technology.",
                       "The three goals are Confidentiality, Integrity and Availability (the CIA triad).",
                       "Small habits prevent most attacks."],
    },
    {
        "title": "2. What is phishing?",
        "definition": "Phishing is a scam where criminals pretend to be a trusted person or organisation to trick you into revealing information or clicking a harmful link.",
        "example": "An SMS says 'Your bank account is blocked. Click this link to verify now.' The link opens a fake bank page that steals your login.",
        "signs": ["Urgent or threatening language", "Requests for passwords, OTPs or card details",
                  "Generic greetings such as 'Dear customer'", "Links whose domain does not match the real organisation",
                  "Unexpected attachments"],
        "prevention": ["Never click links in unexpected messages - type the official address yourself",
                       "Never share OTPs or passwords", "Check the sender address carefully",
                       "Report phishing to your provider and delete it"],
        "key_points": ["Real organisations do not ask for your password or OTP.",
                       "Urgency is a manipulation tactic.", "When unsure, contact the organisation using its official number."],
    },
    {
        "title": "3. What is malware?",
        "definition": "Malware is malicious software - such as viruses, trojans, spyware and worms - designed to harm your device or steal data.",
        "example": "A 'free' cracked game includes a hidden trojan that records your keystrokes and sends saved passwords to a criminal.",
        "signs": ["Pop-ups and ads appearing out of nowhere", "Programs you did not install",
                  "Antivirus turned off by itself", "Sudden battery drain or high data use"],
        "prevention": ["Download software only from official sources", "Keep antivirus and system updates on",
                       "Do not open unexpected attachments", "Avoid pirated software and unknown USB drives"],
        "key_points": ["Malware often arrives through attachments, fake downloads and malicious ads.",
                       "Updates fix the holes malware uses.", "If infected: disconnect from the internet, scan, change passwords from a clean device."],
    },
    {
        "title": "4. What is ransomware?",
        "definition": "Ransomware is malware that locks or encrypts your files and demands payment to restore access.",
        "example": "A staff member opens a fake invoice. Soon every file on the shared drive is encrypted and a note demands cryptocurrency.",
        "signs": ["Files that suddenly cannot be opened or have strange extensions",
                  "A ransom note on the screen or in folders", "Sudden mass file renaming"],
        "prevention": ["Keep offline or cloud backups (the 3-2-1 rule)", "Update systems and apps promptly",
                       "Be careful with attachments and links", "Use limited user accounts, not administrator, for daily work"],
        "key_points": ["Backups are the best defence.", "Paying does not guarantee your files come back.",
                       "Disconnect the device from the network immediately and report it."],
    },
    {
        "title": "5. What is social engineering?",
        "definition": "Social engineering manipulates people psychologically - using trust, fear, urgency or curiosity - so they give up information or access.",
        "example": "A caller claims to be from IT support and says your account is hacked. They ask you to read out the code you just received.",
        "signs": ["Pressure to act immediately", "Requests to bypass normal procedures",
                  "Someone you do not know asking for sensitive details", "Offers that seem too good to be true"],
        "prevention": ["Pause and verify through an independent channel", "Never share codes or passwords, even with 'support'",
                       "Limit personal details shared on social media", "Follow your organisation's verification rules"],
        "key_points": ["Attackers target people because people are easier than systems.",
                       "It is always okay to say 'I will call you back on the official number'.",
                       "Phishing, vishing (calls) and smishing (SMS) are all social engineering."],
    },
    {
        "title": "6. What is identity theft?",
        "definition": "Identity theft is when someone uses your personal information - name, ID number, bank or card details - without permission, usually for fraud.",
        "example": "A criminal uses leaked personal details to open a loan or online account in your name.",
        "signs": ["Bills or accounts you do not recognise", "Bank transactions you did not make",
                  "Credit or loan rejections that surprise you", "Mail or alerts about services you never joined"],
        "prevention": ["Share ID and personal numbers only when truly necessary", "Shred or securely delete sensitive documents",
                       "Monitor bank and card statements", "Use different passwords and enable alerts on important accounts"],
        "key_points": ["Data leaked in one breach is reused against you elsewhere.",
                       "Act fast: contact your bank and the relevant authorities.", "Prevention is far easier than recovery."],
    },
    {
        "title": "7. How to create strong passwords",
        "definition": "A strong password is long, unique and hard to guess. A passphrase of several random words is often best.",
        "example": "'Blue-Tractor-Coffee-Rain-42!' is far stronger and easier to remember than 'P@ssw0rd1'.",
        "signs": ["Using the same password on many sites", "Passwords based on names, birthdays or 'qwerty'",
                  "Passwords saved in notes or shared in chat"],
        "prevention": ["Use at least 12-16 characters", "Use a different password for every account",
                       "Store them in a reputable password manager", "Never share passwords - and change them after any breach"],
        "key_points": ["Length beats complexity.", "Uniqueness stops one breach from becoming many.",
                       "A password manager remembers so you do not have to."],
    },
    {
        "title": "8. Two-factor authentication (2FA)",
        "definition": "2FA adds a second proof of identity - such as a code from an app - on top of your password, so a stolen password alone is not enough.",
        "example": "Even if a criminal learns your e-mail password, they cannot log in without the code from your authenticator app.",
        "signs": ["Unexpected 2FA codes arriving (someone is trying to log in)", "Prompts to approve a login you did not start"],
        "prevention": ["Turn on 2FA for e-mail, banking and social media first", "Prefer authenticator apps or security keys over SMS",
                       "Never share your 2FA code with anyone", "Save backup codes somewhere safe"],
        "key_points": ["2FA blocks the majority of account takeovers.",
                       "A code you did not request means your password may be exposed - change it.", "Anyone asking for your code is a scammer."],
    },
    {
        "title": "9. Safe browsing practices",
        "definition": "Safe browsing means using the web in ways that reduce your risk of scams, malicious sites and tracking.",
        "example": "Instead of clicking a 'delivery problem' link in an SMS, you open the courier's official app and check the tracking number there.",
        "signs": ["Browser security warnings", "Sites that demand downloads to 'view' content",
                  "Fake virus alerts and pop-ups", "Misspelled or strange domain names"],
        "prevention": ["Type addresses yourself or use bookmarks for banking and shopping", "Keep your browser updated",
                       "Avoid logging in on public Wi-Fi, or use a trusted VPN", "Check the domain before entering any information"],
        "key_points": ["The padlock (HTTPS) means the connection is encrypted - not that the site is honest.",
                       "Be careful with downloads and browser extensions.", "When in doubt, leave the page."],
    },
    {
        "title": "10. Online privacy and data protection",
        "definition": "Online privacy is controlling who can see and use your personal data. Data protection means keeping that data secure.",
        "example": "A quiz app asks for your contacts and location. You deny the permissions because the quiz does not need them.",
        "signs": ["Apps requesting permissions they do not need", "Ads that seem to know private details",
                  "Notifications of data breaches involving your accounts"],
        "prevention": ["Review app permissions and privacy settings", "Share less on social media",
                       "Use privacy-respecting browser settings", "Delete accounts you no longer use"],
        "key_points": ["Your data has value - share it deliberately.", "Fewer accounts and fewer permissions mean less exposure.",
                       "Check if your e-mail appears in known breaches and change affected passwords."],
    },
]


def render() -> None:
    page_header("Cybersecurity Learning Center",
                "Ten short lessons that explain the most important security topics in simple English.")

    titles = [lesson["title"] for lesson in LESSONS]
    choice = st.selectbox("Choose a lesson", titles, key="lesson_choice")
    lesson = LESSONS[titles.index(choice)]
    progress = (titles.index(choice) + 1) / len(titles)
    st.progress(progress, text=f"Lesson {titles.index(choice) + 1} of {len(titles)}")

    st.markdown(f'<div class="cs-card"><h4>📘 Simple definition</h4><p>{lesson["definition"]}</p></div>',
                unsafe_allow_html=True)
    st.markdown(f'<div class="cs-card"><h4>🌍 Real-world example</h4><p>{lesson["example"]}</p></div>',
                unsafe_allow_html=True)
    left, right = st.columns(2)
    with left:
        st.markdown("#### 🚩 Common warning signs")
        for item in lesson["signs"]:
            st.markdown(f"- {item}")
    with right:
        st.markdown("#### 🛡️ Prevention methods")
        for item in lesson["prevention"]:
            st.markdown(f"- {item}")
    st.markdown("#### 🎯 Key learning points")
    for item in lesson["key_points"]:
        st.success(item)
    st.caption("Ready to test yourself? Open **Cybersecurity Quiz** from the sidebar.")
