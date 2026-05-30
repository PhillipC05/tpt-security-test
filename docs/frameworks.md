# Compliance Frameworks

TPT maps every finding and audit check to one or more controls in the configured frameworks. The same finding can appear under multiple frameworks simultaneously.

## Using frameworks

Pass any combination of framework names to `--framework`:

```bash
tpt scan example.com --framework soc2,iso27001,hipaa
tpt audit --provider aws --framework soc2,hipaa
tpt import scan.nessus --framework iso27001
```

The framework name is the filename of the YAML mapping file without the extension. `mappings/soc2.yaml` → `soc2`.

---

## SOC 2 Type II (Trust Services Criteria)

File: `mappings/soc2.yaml`

SOC 2 is an auditing standard developed by the AICPA. The **Trust Services Criteria (TSC)** define the controls evaluated during a Type II audit. TPT maps findings to the **Common Criteria (CC)** series, which covers security across all five trust service categories.

### Mapped controls

| Control ID | Name | Typical finding categories |
|------------|------|--------------------------|
| CC6.1 | Logical and physical access controls | web (critical/high), api, config, secrets |
| CC6.2 | New user and access credential management | config (critical/high), secrets |
| CC6.3 | Role-based access and authorisation | api, secrets |
| CC6.6 | Security measures against threats outside system boundaries | network, web, api, email, infrastructure |
| CC6.7 | Transmission of data restricted to authorised users | crypto, web (critical/high) |
| CC7.1 | Detection and monitoring of vulnerabilities and threats | network, web, dependency, infrastructure, kubernetes |
| CC7.2 | Monitoring of system components | config, dependency, infrastructure |
| CC8.1 | Change management controls | config, dependency |
| CC9.2 | Assessment of vendor and third-party risks | api |

### Relevance levels

- **direct** — the finding is a direct violation of this control
- **supporting** — the finding is relevant evidence but not a direct violation

---

## ISO/IEC 27001:2022 (Annex A)

File: `mappings/iso27001.yaml`

ISO 27001 is the international standard for information security management systems (ISMS). Annex A contains the reference control set. TPT maps findings to the **Annex A controls** from the 2022 revision.

### Mapped controls

| Control ID | Name | Typical finding categories |
|------------|------|--------------------------|
| A.5.14 | Information transfer | crypto, email |
| A.5.15 | Access control | config, api, infrastructure |
| A.5.17 | Authentication information | api, secrets, idp findings |
| A.5.18 | Access rights | api |
| A.5.23 | Information security for use of cloud services | ai_governance |
| A.8.8 | Management of technical vulnerabilities | network, web, config, dependency, secrets, infrastructure |
| A.8.9 | Configuration management | web, config, infrastructure, kubernetes |
| A.8.19 | Installation of software on operational systems | config, dependency |
| A.8.20 | Networks security | network, crypto, email, infrastructure, kubernetes |
| A.8.21 | Security of network services | network, email |
| A.8.22 | Segregation of networks | network (critical/high) |
| A.8.24 | Use of cryptography | crypto |
| A.8.25 | Secure development life cycle | web |
| A.8.29 | Security testing in development and acceptance | web, api |

---

## HIPAA Security Rule

File: `mappings/hipaa.yaml`

HIPAA applies to covered entities (healthcare providers, health plans) and their business associates. The **Security Rule** (45 CFR Part 164) requires safeguards for electronic Protected Health Information (ePHI).

TPT maps findings to the **Technical Safeguards (§164.312)** and relevant **Administrative Safeguards (§164.308)**.

### Mapped controls

| Control ID | Name | Typical finding categories |
|------------|------|--------------------------|
| §164.308(a)(1) | Risk Analysis and Risk Management | network, web, config, dependency, infrastructure |
| §164.308(a)(3) | Workforce Security | kubernetes |
| §164.308(a)(5) | Security Awareness and Training | config |
| §164.308(a)(8) | Evaluation | dependency |
| §164.310(d)(1) | Device and Media Controls | infrastructure |
| §164.312(a)(1) | Access Control | web, api, config, infrastructure, kubernetes |
| §164.312(a)(2)(i) | Unique User Identification | api, secrets |
| §164.312(a)(2)(iv) | Automatic Logoff | config |
| §164.312(b) | Audit Controls | web, api |
| §164.312(d) | Person or Entity Authentication | secrets, idp findings |
| §164.312(e)(1) | Transmission Security | network, crypto, email, infrastructure, cloudflare |
| §164.312(e)(2)(ii) | Encryption and Decryption | crypto |

---

## Adding a custom framework

Create a YAML file in the `mappings/` directory. The mapper loads all `*.yaml` files at startup.

### Format

```yaml
# mappings/pci-dss.yaml
# Maps finding categories + severity to PCI DSS v4.0 requirements.

- category: network
  severity: [critical, high]
  controls:
    - id: "1.3.2"
      name: Restrict inbound and outbound traffic to only that necessary
      relevance: direct
    - id: "6.3.3"
      name: All system components are protected from known vulnerabilities
      relevance: supporting

- category: web
  severity: [critical, high]
  controls:
    - id: "6.4.1"
      name: Public-facing web applications are protected against attacks
      relevance: direct

- category: crypto
  severity: [critical, high]
  controls:
    - id: "4.2.1"
      name: Strong cryptography during transit over open/public networks
      relevance: direct
```

Then use it:
```bash
tpt scan example.com --framework pci-dss
tpt audit --provider aws --framework soc2,pci-dss
```

### Category values

Use these exact strings in your YAML:

| Category | Typical findings |
|----------|-----------------|
| `network` | Port scan findings, open services |
| `web` | HTTP vulnerabilities, XSS, CORS |
| `api` | API security, auth gaps |
| `config` | Misconfiguration, hardening gaps |
| `crypto` | TLS/SSL weaknesses, cert issues |
| `email` | SPF/DKIM/DMARC failures |
| `secrets` | Hardcoded credentials |
| `dependency` | CVEs in dependencies |
| `infrastructure` | Linux hardening gaps |
| `kubernetes` | Cluster security gaps |
| `ai_governance` | AI-specific security controls |

### Severity values

`critical`, `high`, `medium`, `low`, `info` — can be combined in the `severity` array.

---

## Framework coverage report

After any scan or audit, the HTML and PDF reports include a **Compliance Control Coverage** table showing which specific control IDs were triggered and at what relevance level. This table is suitable for sharing with auditors as evidence of automated control testing.

The JSON report includes the full control mapping on each finding:

```json
{
  "controls": [
    {
      "framework": "soc2",
      "controlId": "CC6.6",
      "controlName": "Security measures against threats outside system boundaries",
      "relevance": "direct"
    },
    {
      "framework": "hipaa",
      "controlId": "§164.312(e)(1)",
      "controlName": "Transmission Security",
      "relevance": "direct"
    }
  ]
}
```
