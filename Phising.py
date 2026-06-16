"""
=======================================================
  Project 3: Phishing Awareness Analysis Tool
  Goal: Analyze emails/messages to detect phishing attempts
  Skills: Threat analysis, cyber attack awareness, security thinking
=======================================================
"""

import re
from urllib.parse import urlparse
import sys
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

SUSPICIOUS_KEYWORDS = [
    "urgent", "verify your account", "click here", "act now",
    "your account has been suspended", "confirm your identity",
    "you have won", "free gift", "limited time offer",
    "update your payment", "unusual activity", "security alert",
    "login immediately", "reset your password now", "wire transfer",
    "bank account", "social security", "you've been selected",
    "claim your prize", "congratulations", "dear customer",
    "dear user", "account will be closed", "immediate action required",
    "verify now", "your information", "credit card", "expires soon",
    "kindly", "do not ignore", "failure to respond"
]

SUSPICIOUS_DOMAINS = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "is.gd", "cli.gs", "shorturl.at", "cutt.ly", "rb.gy"
]

LEGITIMATE_DOMAINS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "paypal.com", "facebook.com", "instagram.com", "twitter.com",
    "linkedin.com", "github.com"
]

SUSPICIOUS_SENDER_PATTERNS = [
    r"[a-z0-9]+@[a-z0-9-]+\.(ru|cn|tk|ml|ga|cf|gq|xyz)",
    r"support@.*\.com\..*",
    r"noreply@.*\d{3,}.*",
    r".*@.*-secure.*\.com",
    r".*@.*-verify.*\.com",
    r".*@.*update.*\.com",
]


def extract_urls(text):
    """Extract all URLs from the message."""
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    return re.findall(url_pattern, text, re.IGNORECASE)


def check_suspicious_keywords(text):
    """Find suspicious keywords/phrases in the message."""
    found = []
    text_lower = text.lower()
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword.lower() in text_lower:
            found.append(keyword)
    return found


def analyze_urls(urls):
    """Analyze URLs for phishing indicators."""
    results = []
    for url in urls:
        flags = []
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()

            # Check URL shorteners
            if any(short in domain for short in SUSPICIOUS_DOMAINS):
                flags.append("⚠️  Shortened/masked URL (hides real destination)")

            # Check for IP address instead of domain
            if re.match(r'\d+\.\d+\.\d+\.\d+', domain):
                flags.append("🚨 IP address used instead of domain name")

            # Check for misleading domains (e.g. paypal-secure.com)
            for legit in LEGITIMATE_DOMAINS:
                legit_name = legit.split('.')[0]
                if legit_name in domain and legit not in domain:
                    flags.append(f"🚨 Fake domain mimicking '{legit_name}'")
                    break

            # Check for too many subdomains
            parts = domain.split('.')
            if len(parts) > 4:
                flags.append("⚠️  Suspicious: Too many subdomains")

            # Check for HTTPS
            if parsed.scheme != 'https':
                flags.append("⚠️  Not using HTTPS (insecure connection)")

            # Check domain length
            if len(domain) > 50:
                flags.append("⚠️  Unusually long domain name")

        except Exception:
            flags.append("❓ Could not parse URL")

        results.append({"url": url, "flags": flags})
    return results


def check_sender(sender_email):
    """Analyze the sender's email address."""
    if not sender_email:
        return []

    flags = []
    email_lower = sender_email.lower()

    for pattern in SUSPICIOUS_SENDER_PATTERNS:
        if re.search(pattern, email_lower):
            flags.append(f"🚨 Suspicious sender pattern: {sender_email}")
            break

    # Check for typosquatting
    for legit in LEGITIMATE_DOMAINS:
        legit_name = legit.split('.')[0]
        if legit_name in email_lower:
            domain_part = email_lower.split('@')[-1] if '@' in email_lower else ''
            if legit not in domain_part:
                flags.append(f"🚨 Email may be impersonating '{legit_name}'")

    # Check for generic sender
    generic_senders = ["noreply", "no-reply", "donotreply", "support", "admin",
                       "security", "account", "service", "team", "helpdesk"]
    local_part = email_lower.split('@')[0] if '@' in email_lower else ''
    if any(g in local_part for g in generic_senders):
        flags.append("⚠️  Generic sender name (often used in phishing)")

    return flags


def check_urgency_and_threats(text):
    """Detect urgency/fear tactics used in phishing."""
    urgency_patterns = [
        r'\b(immediately|urgent|asap|right now|within \d+ hours?|expires?)\b',
        r'\b(suspended|blocked|disabled|terminated|closed|deleted)\b',
        r'\b(won\'t be able|lose access|permanently|last chance)\b',
        r'\b(verify|confirm|validate|update) (immediately|now|today)\b',
    ]
    threats_found = []
    for pattern in urgency_patterns:
        matches = re.findall(pattern, text, re.IGNORECASE)
        if matches:
            threats_found.extend(matches)

    return list(set([m if isinstance(m, str) else ' '.join(m) for m in threats_found]))


def check_grammar(text):
    """Simple check for common grammar red flags in phishing."""
    flags = []

    # Unusual capitalization
    if len(re.findall(r'\b[A-Z]{4,}\b', text)) > 3:
        flags.append("⚠️  Excessive capitalization (pressure tactic)")

    # Too many exclamation marks
    if text.count('!') > 3:
        flags.append("⚠️  Excessive exclamation marks (urgency tactic)")

    # Check for generic salutation
    if re.search(r'\b(dear (customer|user|member|account holder|valued customer))\b',
                 text, re.IGNORECASE):
        flags.append("⚠️  Generic greeting — legitimate orgs use your real name")

    return flags



def calculate_risk_score(keyword_count, url_flags_count, sender_flags,
                          urgency_count, grammar_flags):
    """Calculate overall phishing risk score (0–100)."""
    score = 0
    score += min(keyword_count * 5, 30)   # Max 30 pts from keywords
    score += min(url_flags_count * 10, 30) # Max 30 pts from URL issues
    score += min(len(sender_flags) * 10, 20) # Max 20 pts from sender
    score += min(urgency_count * 5, 15)   # Max 15 pts from urgency
    score += min(len(grammar_flags) * 5, 5) # Max 5 pts from grammar
    return min(score, 100)


def get_risk_label(score):
    """Convert score to human-readable risk label."""
    if score >= 75:
        return "🔴 HIGH RISK — Almost certainly PHISHING"
    elif score >= 45:
        return "🟠 MEDIUM RISK — Likely phishing, proceed with caution"
    elif score >= 20:
        return "🟡 LOW RISK — Some suspicious elements detected"
    else:
        return "🟢 SAFE — No significant phishing indicators found"



def analyze_message(message, sender_email=""):
    """
    Full phishing analysis of a message.
    Returns a structured report dictionary.
    """
    print("\n" + "=" * 60)
    print("  🔍 PHISHING AWARENESS ANALYSIS TOOL")
    print("=" * 60)

    # Run all checks
    keywords_found       = check_suspicious_keywords(message)
    urls_found           = extract_urls(message)
    url_analysis         = analyze_urls(urls_found)
    sender_flags         = check_sender(sender_email)
    urgency_threats      = check_urgency_and_threats(message)
    grammar_flags        = check_grammar(message)

    # Count total URL flags
    total_url_flags = sum(len(u["flags"]) for u in url_analysis)

    # Calculate risk score
    score = calculate_risk_score(
        len(keywords_found), total_url_flags,
        sender_flags, len(urgency_threats), grammar_flags
    )
    risk_label = get_risk_label(score)

    # ── Print Report ──────────────────────────────

    print(f"\n📊 RISK SCORE: {score}/100")
    print(f"   {risk_label}\n")

    # Sender analysis
    if sender_email:
        print(f"📧 SENDER: {sender_email}")
        if sender_flags:
            for flag in sender_flags:
                print(f"   {flag}")
        else:
            print("   ✅ Sender looks okay")

    # Suspicious keywords
    print(f"\n🔑 SUSPICIOUS KEYWORDS FOUND ({len(keywords_found)}):")
    if keywords_found:
        for kw in keywords_found:
            print(f"   🚩 '{kw}'")
    else:
        print("   ✅ No suspicious keywords")

    # URL analysis
    print(f"\n🌐 URLs FOUND ({len(urls_found)}):")
    if url_analysis:
        for item in url_analysis:
            print(f"   URL: {item['url'][:60]}{'...' if len(item['url']) > 60 else ''}")
            if item["flags"]:
                for flag in item["flags"]:
                    print(f"      {flag}")
            else:
                print("      ✅ No URL flags")
    else:
        print("   ℹ️  No URLs found in message")

    # Urgency/threats
    print(f"\n⏰ URGENCY / FEAR TACTICS ({len(urgency_threats)}):")
    if urgency_threats:
        for threat in urgency_threats:
            print(f"   ⚠️  '{threat}'")
    else:
        print("   ✅ No urgency tactics detected")

    # Grammar / style flags
    print(f"\n✍️  STYLE RED FLAGS ({len(grammar_flags)}):")
    if grammar_flags:
        for flag in grammar_flags:
            print(f"   {flag}")
    else:
        print("   ✅ No style issues")

    # Final explanation
    print("\n" + "-" * 60)
    print("📋 SUMMARY — WHY THIS MESSAGE IS (OR ISN'T) UNSAFE:")
    if score >= 45:
        reasons = []
        if keywords_found:
            reasons.append(f"uses {len(keywords_found)} phishing keyword(s) to create alarm")
        if total_url_flags:
            reasons.append(f"contains {total_url_flags} suspicious URL indicator(s)")
        if sender_flags:
            reasons.append("sender email shows impersonation signs")
        if urgency_threats:
            reasons.append("employs urgency/threat tactics to rush the reader")
        if grammar_flags:
            reasons.append("has style patterns common in phishing messages")

        explanation = "This message is likely UNSAFE because it " + "; ".join(reasons) + "."
        print(f"   ❌ {explanation}")
        print("\n   🛡️  RECOMMENDATION: Do NOT click any links.")
        print("      Do NOT provide personal information.")
        print("      Report this message to your security team.")
    else:
        print("   ✅ This message appears relatively safe, but always")
        print("      stay cautious and verify sender identity before")
        print("      clicking links or sharing any information.")

    print("=" * 60)

    return {
        "score": score,
        "risk_label": risk_label,
        "keywords_found": keywords_found,
        "url_analysis": url_analysis,
        "sender_flags": sender_flags,
        "urgency_threats": urgency_threats,
        "grammar_flags": grammar_flags,
    }


if __name__ == "__main__":

    print("\n" + "★" * 60)
    print("  RUNNING SAMPLE PHISHING ANALYSIS TESTS")
    print("★" * 60)

    # ── Test 1: Classic phishing email ──
    test1_message = """
    Dear Customer,

    We have detected UNUSUAL ACTIVITY on your account!
    Your account will be SUSPENDED within 24 hours unless you
    verify your account immediately.

    Click here to confirm your identity and avoid suspension:
    http://paypal-secure-verify.com/login?ref=urgent

    Act NOW! This is your LAST CHANCE to save your account.
    Failure to respond will result in permanent account deletion.

    Regards,
    PayPal Security Team
    """
    test1_sender = "security@paypal-accounts-update.com"

    print("\n\n📩 TEST 1: Classic Phishing Email")
    analyze_message(test1_message, test1_sender)


    # ── Test 2: Prize scam ──
    test2_message = """
    Congratulations!!!
    You have been selected as our lucky winner!
    You've won a FREE iPhone 15 Pro! Claim your prize now before it expires!
    Click this link to claim: https://bit.ly/win-free-iphone
    Limited time offer - Act now!
    """
    test2_sender = "prizeinfo@rewards-claim123.tk"

    print("\n\n📩 TEST 2: Prize / Lottery Scam")
    analyze_message(test2_message, test2_sender)


    # ── Test 3: Legitimate email ──
    test3_message = """
    Hi John,

    Your monthly statement for June 2025 is now available.
    You can view it by logging into your account at https://www.bankofamerica.com

    If you have any questions, please contact our support team.

    Best regards,
    Bank of America Customer Service
    """
    test3_sender = "statements@bankofamerica.com"

    print("\n\n📩 TEST 3: Legitimate Bank Email")
    analyze_message(test3_message, test3_sender)


    # ── Interactive Mode ──
    print("\n\n" + "=" * 60)
    print("  📝 INTERACTIVE MODE — Analyze your own message")
    print("=" * 60)
    print("(Type 'quit' to exit)\n")

    while True:
        print("Paste the email/message to analyze (press Enter twice when done):")
        lines = []
        while True:
            line = input()
            if line == "":
                if lines:
                    break
            elif line.lower() == "quit":
                print("Goodbye! Stay safe online. 🛡️")
                break
            else:
                lines.append(line)

        if lines and lines[-1].lower() != "quit":
            user_message = "\n".join(lines)
            sender = input("\nEnter sender email (or press Enter to skip): ").strip()
            analyze_message(user_message, sender)

            again = input("\nAnalyze another message? (yes/no): ").strip().lower()
            if again != "yes":
                print("\nGoodbye! Stay safe online. 🛡️")
                break
        else:
            break