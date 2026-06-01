# ⚒ Crucible
### Where raw findings are forged into detections

> **Created by [Anush Anandan](https://linkedin.com/in/anush-anandan-39639938a)**  
> © 2026 Anush Anandan — All rights reserved under MIT License

---

## What is Crucible?

Crucible is an AI-powered cybersecurity platform that automatically converts
raw penetration testing findings into actionable SOC detection rules,
MITRE ATT&CK mappings, kill chain narratives, and professional PDF reports.
---

## Key Features

- AI-powered analysis — every finding analysed by Google Gemini
- MITRE ATT&CK automatic mapping and validation
- SIGMA detection rule generation — ready for Splunk / ELK / Sentinel
- Kill chain builder — AI chains findings into attack narrative
- Dual PDF reports — Red Team report + SOC Detection Playbook
- React web dashboard — clean dark-themed interface

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11 + Flask |
| AI Engine | Google Gemini API |
| Detection | SIGMA + MITRE ATT&CK |
| Frontend | React 18 + Vite |
| Database | SQLite |
| Reports | ReportLab |

---

## Installation

```bash
# Clone
git clone https://github.com/anushanandan/crucible.git
cd crucible

# Backend
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp ../.env.example .env
nano .env  # Add your GEMINI_API_KEY

# Frontend
cd ../frontend
npm install
```

## Run

```bash
# Terminal 1
cd backend && source venv/bin/activate && python3 main.py

# Terminal 2
cd frontend && npm run dev

# Open browser
http://localhost:5173
```

---

## Author

**Anush Anandan**  
Cyber Forensics Graduate | CEH v13 | SOC Analyst  
Email: anushanandan01@gmail.com  
LinkedIn: https://www.linkedin.com/in/anush-anandan

---

## License

MIT License — Copyright (c) 2026 **Anush Anandan**  
See [LICENSE](LICENSE) file for full details.  
Attribution required — credit must be given to the original author.

---

## Disclaimer

This tool is for **authorised security testing only**.  
Always obtain written permission before scanning any system.
