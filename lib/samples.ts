export interface Sample {
  id: "safe" | "suspicious" | "phish";
  label: string;
  tone: "emerald" | "amber" | "rose";
  text: string;
}

export const SAMPLES: Sample[] = [
  {
    id: "safe",
    label: "Safe",
    tone: "emerald",
    text: `From: Amazon Web Services <no-reply@aws.amazon.com>
To: billing@acme-corp.com
Reply-To: no-reply@aws.amazon.com
Subject: Your AWS invoice for May 2025 is available
Date: Mon, 02 Jun 2025 08:14:03 +0000
Authentication-Results: mx.acme-corp.com; spf=pass smtp.mailfrom=amazon.com; dkim=pass header.d=amazon.com; dmarc=pass

Hello,

Your AWS invoice for the billing period May 1 - May 31, 2025 is now available.

Account ID: 1234-5678-9012
Invoice ID: 2105 4471 8820
Total amount due: $482.17 USD
Payment method: Visa ending in 4242 (charged automatically)

You can view your invoice and usage details at any time by signing in to the
AWS Billing console: https://console.aws.amazon.com/billing/home

No action is required. If you have questions, contact AWS Support from the
Support Center in your account.

Thank you for using Amazon Web Services.

Amazon Web Services, Inc. is a subsidiary of Amazon.com, Inc.
`,
  },
  {
    id: "suspicious",
    label: "Suspicious",
    tone: "amber",
    text: `From: HR Department <hr-team@acme-corp-hr.net>
To: all-staff@acme-corp.com
Subject: URGENT: Policy Update - Action Required Within 24 Hours
Date: Tue, 03 Jun 2025 07:02:41 +0000

Dear Employee,

Human Resources has released an important update to the Employee Conduct and
Remote Work Policy. All employees must review and acknowledge the new policy
within 24 hours to avoid delays to your payroll and benefits.

Please sign in with your company credentials to confirm your acknowledgment:

http://hr-portal-update[.]com/acknowledge

Failure to complete this step by end of day may result in your account being
flagged for review.

Thank you for your prompt attention.

Human Resources Team
`,
  },
  {
    id: "phish",
    label: "High-Risk Phish",
    tone: "rose",
    text: `From: John Mercer (CEO) <ceo@company.com>
Reply-To: urgent-desk@gmail.com
To: finance-ops@company.com
Subject: URGENT & CONFIDENTIAL - Wire Transfer Needed Today
Date: Wed, 04 Jun 2025 05:47:19 +0000
Received: from mail-sor-f41.google.com (unknown [209.85.220.41]) by mx.company.com; spf=fail
Authentication-Results: mx.company.com; spf=fail smtp.mailfrom=gmail.com; dkim=none; dmarc=fail

Hi,

I am in a closed-door meeting with investors and cannot take calls. I need you
to process an immediate wire transfer of $48,500 to a new vendor to close a
time-sensitive acquisition deal. This must be completed within the hour.

Beneficiary: Northbridge Advisory Ltd
Account number: 40027719 
Routing/SWIFT: NBADGB2L

Keep this strictly confidential and do not discuss it with anyone else on the
team. Reply to this email directly with the confirmation once it is sent. Do
not use the company chat or call me.

Sent from my iPhone

John Mercer
Chief Executive Officer
`,
  },
];
