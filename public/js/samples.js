/**
 * Built-in synthetic phishing scenarios and a benign control for demonstrations.
 */

const EMAIL_SAMPLES = [
  {
    id: "m365",
    name: "Microsoft 365 Credential Harvest (High Risk)",
    category: "Credential Harvesting",
    content: `Delivered-To: victim.user@enterprise.example
Received: from mail-relay.attacker-vps.example ([192.0.2.10])
\tby mx.enterprise.example with ESMTP id 98af4b2c
\tfor <victim.user@enterprise.example>; Fri, 31 Oct 2026 09:14:22 +0000
Authentication-Results: mx.enterprise.example;
\tspf=fail (sender IP 192.0.2.10 is not permitted by domain of microsoft.example);
\tdkim=fail header.d=attacker-vps.example;
\tdmarc=fail action=none header.from=microsoft.example
From: "Microsoft Security Team" <no-reply@microsoft.example>
Return-Path: <bounce-daemon@attacker-vps.example>
Reply-To: security-reply@microsoft-account-assist.example
To: victim.user@enterprise.example
Subject: CRITICAL ALERT: Your Microsoft 365 Password Expires in 2 Hours
Date: Fri, 31 Oct 2026 09:14:20 +0000
Message-ID: <20261031091420.981273@microsoft.example>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<!DOCTYPE html>
<html>
<head><title>Password Expiry Notification</title></head>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #222;">
  <div style="max-width: 600px; margin: 0 auto; border: 1px solid #ddd; padding: 25px; border-radius: 6px;">
    <h2 style="color: #d9381e;">Action Required: Password Expiration Notice</h2>
    <p>Dear Valued User,</p>
    <p>Your corporate Microsoft 365 organizational password is scheduled to expire within <strong>2 hours</strong>. If you do not update your password immediately, your access to Outlook, Teams, and OneDrive will be locked.</p>
    <p style="margin: 30px 0;">
      <a href="http://login.microsoftonline.account-verify.example/auth?user=victim.user" style="background-color: #0078d4; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 4px; font-weight: bold; display: inline-block;">Keep Current Password</a>
    </p>
    <p>Or alternatively, verify at: <a href="http://login.microsoftonline.account-verify.example/auth">https://login.microsoftonline.example/common/oauth2/authorize</a></p>
    <hr style="border: 0; border-top: 1px solid #eee; margin: 25px 0;" />
    <p style="font-size: 11px; color: #777;">Training example</p>
  </div>
</body>
</html>`
  },
  {
    id: "bec",
    name: "Executive BEC Wire Fraud Request (High Risk)",
    category: "Business Email Compromise",
    content: `Delivered-To: accountant@company-holdings.example
Received: from mail-out.public-relay.example ([192.0.2.11])
\tby mx.company-holdings.example with ESMTP id bc82371a;
\tFri, 31 Oct 2026 10:22:15 +0000
Authentication-Results: mx.company-holdings.example;
\tspf=softfail (domain company-holdings.example does not designate 192.0.2.11 as permitted sender);
\tdkim=none;
\tdmarc=fail action=quarantine header.from=company-holdings.example
From: "Example Executive, CEO" <executive@company-holdings.example>
Return-Path: <exec-dispatch@offshore-mail-hub.example>
Reply-To: ceo.executive.confidential@gmail.example
To: accountant@company-holdings.example
Subject: URGENT & CONFIDENTIAL: Vendor Acquisition Wire Transfer Request
Date: Fri, 31 Oct 2026 10:22:00 +0000
Message-ID: <RV-EXEC-20261031-102200@company-holdings.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

Hello Finance Team,

I am currently in an all-day executive board meeting and unable to take incoming calls.

We are finalizing a time-sensitive acquisition settlement today. I need you to initiate a priority wire transfer of $84,500.00 immediately to our outside legal counsel's escrow account before the 2:00 PM cutoff window closes.

Please review the revised invoice and bank routing details below:
Bank: [training placeholder]
Routing Number: [training placeholder]
Swift Code: [training placeholder]
Account Number: [training placeholder]

Do not process this through regular accounts payable channels to maintain strict transaction confidentiality. Reply directly to this email as soon as the wire transfer confirmation receipt is processed so I can sign off during the executive recess.

Best regards,

Example Executive
Chief Executive Officer
Company Holdings International`
  },
  {
    id: "docusign",
    name: "DocuSign Macro Malware Dropper (Critical)",
    category: "Malicious Attachment",
    content: `Delivered-To: legal@techglobal.example
Received: from mx-outbound.bulletproof-host.example ([192.0.2.12])
\tby mx.techglobal.example with ESMTP id d78c9192;
\tFri, 31 Oct 2026 11:45:00 +0000
Authentication-Results: mx.techglobal.example;
\tspf=fail (domain docusign.example does not designate 192.0.2.12);
\tdkim=fail;
\tdmarc=fail action=reject header.from=docusign.example
From: "DocuSign Electronic Signature Service" <service@docusign.example>
Return-Path: <bounce@bulletproof-host.example>
To: legal@techglobal.example
Subject: Please DocuSign: Q4 Consulting Agreement & Billing Statement.docm
Date: Fri, 31 Oct 2026 11:44:30 +0000
Message-ID: <DOCU-20261031-114430-8812@docusign.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="----=_Part_991248_182746.20261031"

------=_Part_991248_182746.20261031
Content-Type: text/html; charset=UTF-8

<!DOCTYPE html>
<html>
<body>
  <div style="font-family: Arial, sans-serif; padding: 20px;">
    <h3 style="color: #2e6930;">DocuSign Electronic Envelope</h3>
    <p>Dear Customer,</p>
    <p>All parties have signed the revised mutual agreement. Please review the attached document and enable editing content/macros to view the verified digital signature stamp.</p>
    <p>Document Name: <strong>Completed_Document_Invoice_2026.docm</strong></p>
    <p>Alternate viewing portal: <a href="http://docuslgn.secure-signer.example/view">Review Online Document</a></p>
  </div>
</body>
</html>

------=_Part_991248_182746.20261031
Content-Type: application/vnd.ms-word.document.macroEnabled.12; name="Completed_Document_Invoice_2026.docm"
Content-Disposition: attachment; filename="Completed_Document_Invoice_2026.docm"
Content-Transfer-Encoding: base64

VHJhaW5pbmcgcGxhY2Vob2xkZXIuIE5vIGRvY3VtZW50IG9yIG1hY3JvLg==
------=_Part_991248_182746.20261031--`
  },
  {
    id: "mfa",
    name: "IT Duo MFA Token Desync / IP Phish (High Risk)",
    category: "IT Impersonation",
    content: `Delivered-To: staff@acme-systems.example
Received: from unassigned-vps.nodes.example ([192.0.2.13])
\tby mx.acme-systems.example with ESMTP id mfa88921;
\tFri, 31 Oct 2026 12:30:10 +0000
Authentication-Results: mx.acme-systems.example;
\tspf=neutral;
\tdkim=none;
\tdmarc=none
From: "IT Helpdesk & Duo Support" <admin-notify@acme-support-desk.example>
Return-Path: <nobody@unassigned-vps.nodes.example>
Reply-To: support@acme-support-desk.example
To: staff@acme-systems.example
Subject: URGENT: Re-authenticate your Duo MFA Token within 24 hours
Date: Fri, 31 Oct 2026 12:30:00 +0000
Message-ID: <MFA-RESET-20261031-123000@acme-support-desk.example>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<!DOCTYPE html>
<html>
<body style="font-family: sans-serif; padding: 20px;">
  <div style="max-width: 550px; border-left: 4px solid #ff9800; padding: 15px; background: #fff8e1;">
    <h3>IT Security Notice: Multifactor Authentication Push Desynchronized</h3>
    <p>Dear User,</p>
    <p>Our automated identity management system detected an out-of-sync Duo Push authenticator for your Active Directory account. Your access privileges will be revoked within 24 hours unless you re-authenticate.</p>
    <p>Please log in immediately to synchronize your hardware key:</p>
    <p><a href="http://192.0.2.13/owa/auth/duo-verify.php">Synchronize Duo MFA Token Now</a></p>
    <p>Help Desk Ticket ID: #INC-89210-SEC</p>
  </div>
</body>
</html>`
  },
  {
    id: "crypto",
    name: "Crypto Wallet Confiscation & Homoglyph (Critical)",
    category: "Extortion & IDN Attack",
    content: `Delivered-To: trader@cryptoinvest.example
Received: from mx.tor-exit-node.example ([192.0.2.14])
\tby mx.cryptoinvest.example with ESMTP id btc9910;
\tFri, 31 Oct 2026 13:05:00 +0000
Authentication-Results: mx.cryptoinvest.example;
\tspf=fail;
\tdkim=fail
From: "Coinbase Security Compliance" <compliance@cоinbase.example>
Return-Path: <spoof@tor-exit-node.example>
To: trader@cryptoinvest.example
Subject: CRITICAL: Your Cryptocurrency Wallet has been Flagged for Seizure
Date: Fri, 31 Oct 2026 13:04:45 +0000
Message-ID: <COIN-20261031-130445@cоinbase.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

Dear Customer,

Under international anti-money laundering (AML) regulatory audits, your institutional wallet address has been flagged for immediate suspension within 24 hours.

To prevent permanent confiscation of your assets, you must verify your identity and transfer a temporary unfreeze collateral of 0.25 BTC to the official compliance escrow address:
BTC Wallet Address: [training placeholder]

Failure to comply within 24 hours will result in permanent account termination and referral to law enforcement.

Coinbase Asset Protection Unit`
  },
  {
    id: "clean",
    name: "Simulated GitHub Release Notification (Clean/Benign)",
    category: "Legitimate Corporate Mail",
    content: `Delivered-To: subscriber@gmail.example
Received: from mail-ed1-f67.google.example ([192.0.2.15])
\tby mx.google.example with ESMTPS id j82si9810plm.demo;
\tFri, 31 Oct 2026 08:00:00 -0700
Authentication-Results: mx.google.example;
\tspf=pass (google.example: domain of dispatch@github.example designates 192.0.2.15 as permitted sender);
\tdkim=pass header.i=@github.example header.s=s20210906 header.b=X9bK8;
\tdmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.example
From: "GitHub" <dispatch@github.example>
Return-Path: <dispatch@github.example>
To: subscriber@gmail.example
Subject: [GitHub] Release v2.5.0 is now available
Date: Fri, 31 Oct 2026 08:00:00 -0700
Message-ID: <github/release/notif-20261031@github.example>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; color: #24292f;">
  <div style="max-width: 600px; margin: 0 auto; padding: 20px;">
    <h2>Release v2.5.0 Published</h2>
    <p>Hi developer,</p>
    <p>A new release of your subscribed repository has been published with bug fixes, performance improvements, and documentation updates.</p>
    <p><a href="https://github.example/example/project/releases/tag/v2.5.0">View Release Notes on GitHub</a></p>
    <hr style="border: 0; border-top: 1px solid #d0d7de; margin: 24px 0;" />
    <p style="font-size: 12px; color: #57606a;">You are receiving this email because you subscribed to repository notifications. <a href="https://github.example/settings/notifications">Manage notification preferences</a>.</p>
  </div>
</body>
</html>`
  }
];

window.EMAIL_SAMPLES = EMAIL_SAMPLES;
