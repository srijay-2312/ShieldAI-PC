class SecurityAssistant:

    def respond(self, question):

        text = question.lower().strip()

        if not text:
            return "Please enter a cybersecurity question."

        # ====================================================
        # PHISHING
        # ====================================================

        if any(word in text for word in [
            "phishing",
            "phishing email",
            "fake email"
        ]):
            return (
                "Phishing is an attempt to steal sensitive information by "
                "pretending to be a trusted person or organization.\n\n"
                "Recommended actions:\n"
                "• Do not click unexpected links.\n"
                "• Do not download suspicious attachments.\n"
                "• Verify the sender independently.\n"
                "• Never share passwords or OTPs.\n"
                "• Visit the official website manually instead of using the link."
            )

        # ====================================================
        # OTP SCAMS
        # ====================================================

        if any(word in text for word in [
            "otp",
            "one time password"
        ]):
            return (
                "Never share an OTP with another person, including someone "
                "claiming to be from a bank, company, or support team.\n\n"
                "A legitimate service normally does not ask you to verbally "
                "share an OTP."
            )

        # ====================================================
        # SUSPICIOUS URL
        # ====================================================

        if any(word in text for word in [
            "suspicious url",
            "suspicious link",
            "fake link",
            "malicious url",
            "url"
        ]):
            return (
                "Before opening a suspicious URL:\n\n"
                "• Check the domain spelling carefully.\n"
                "• Look for unexpected subdomains.\n"
                "• Avoid shortened links from unknown senders.\n"
                "• Do not assume HTTPS alone means a site is trustworthy.\n"
                "• Use ShieldAI's URL Scanner to inspect the link locally."
            )

        # ====================================================
        # STRONG PASSWORD CREATION
        # IMPORTANT:
        # This must come before the general password checks.
        # ====================================================

        if any(phrase in text for phrase in [
            "strong password",
            "create a password",
            "create strong password",
            "create a strong password",
            "good password",
            "secure password",
            "password tips",
            "better password"
        ]):
            return (
                "To create a strong password:\n\n"
                "• Use at least 12–16 characters.\n"
                "• Combine uppercase letters, lowercase letters, numbers, and symbols.\n"
                "• Avoid names, birthdays, phone numbers, and common words.\n"
                "• Do not reuse the same password across multiple accounts.\n"
                "• Use a unique password for every important account.\n"
                "• Consider using a trusted password manager.\n"
                "• Enable multi-factor authentication whenever possible."
            )

        # ====================================================
        # COMPROMISED PASSWORD
        # ====================================================

        if any(phrase in text for phrase in [
            "password stolen",
            "password hacked",
            "password exposed",
            "password leaked",
            "password compromised",
            "someone knows my password",
            "my password was stolen",
            "my password was hacked",
            "my password was leaked"
        ]):
            return (
                "If you think your password has been exposed:\n\n"
                "• Change it immediately from a trusted device.\n"
                "• Use a unique password for each important account.\n"
                "• Enable multi-factor authentication.\n"
                "• Sign out of unknown or suspicious sessions.\n"
                "• Check whether other accounts reused the same password."
            )

        # ====================================================
        # GENERAL PASSWORD SECURITY
        # ====================================================

        if "password" in text:
            return (
                "Password security recommendations:\n\n"
                "• Use long and unique passwords.\n"
                "• Avoid reusing passwords between accounts.\n"
                "• Use a trusted password manager if possible.\n"
                "• Enable multi-factor authentication.\n"
                "• Never share your password with another person."
            )

        # ====================================================
        # BANK / UPI / PAYMENT SCAMS
        # ====================================================

        if any(word in text for word in [
            "bank",
            "upi",
            "payment",
            "money",
            "transaction"
        ]):
            return (
                "If a message claims your bank or UPI account is blocked, "
                "do not use links or phone numbers provided in the message.\n\n"
                "Open the official banking application or contact the bank "
                "using its verified customer-support details."
            )

        # ====================================================
        # MALWARE
        # ====================================================

        if any(word in text for word in [
            "virus",
            "malware",
            "infected",
            "trojan"
        ]):
            return (
                "If you suspect malware:\n\n"
                "• Disconnect from unnecessary networks if appropriate.\n"
                "• Run a trusted antivirus or security scan.\n"
                "• Remove suspicious recently installed software.\n"
                "• Update the operating system and applications.\n"
                "• Change important passwords from a trusted device if credentials "
                "may have been exposed."
            )

        # ====================================================
        # TECH SUPPORT / REMOTE ACCESS SCAMS
        # ====================================================

        if any(word in text for word in [
            "tech support",
            "support call",
            "remote access",
            "anydesk",
            "teamviewer",
            "screen sharing",
            "remote software"
        ]):
            return (
                "Unexpected technical-support requests can be scams.\n\n"
                "Do not install remote-access software or provide screen access "
                "because an unknown person asks you to. Contact the company using "
                "its official support channel instead."
            )

        # ====================================================
        # GENERAL SECURITY TIPS
        # ====================================================

        if any(word in text for word in [
            "safe",
            "stay safe",
            "security tips",
            "cybersecurity tips"
        ]):
            return (
                "Basic security checklist:\n\n"
                "• Use unique passwords.\n"
                "• Enable multi-factor authentication.\n"
                "• Keep software updated.\n"
                "• Verify unexpected requests independently.\n"
                "• Avoid unknown links and attachments.\n"
                "• Never share passwords or OTPs.\n"
                "• Back up important files."
            )

        # ====================================================
        # DEFAULT RESPONSE
        # ====================================================

        return (
            "I can currently help with phishing, suspicious URLs, OTP scams, "
            "password security, banking scams, malware, fake technical support, "
            "remote-access scams, and general cybersecurity safety.\n\n"
            "Try asking: 'What should I do if I receive a phishing email?'"
        )


# ============================================================
# COMMAND-LINE TEST MODE
# ============================================================

if __name__ == "__main__":

    assistant = SecurityAssistant()

    print("ShieldAI Security Assistant")
    print("Type 'exit' or 'quit' to stop.")

    while True:

        question = input("\nAsk ShieldAI: ")

        if question.lower().strip() in [
            "exit",
            "quit"
        ]:
            break

        print(
            "\n" + assistant.respond(question)
        )