# Prompt Sanitizer

![Prompt Sanitizer Screenshot](img/pic.png)

## Overview

Prompt Sanitizer is a quick tool to sanitize prompts you find online before using them. Paste any prompt and instantly detect and remove malicious injections, XSS attacks, SQL injection attempts, and other security threats.

Try it live: https://jailbreak-academy.lovable.app

## Quick Start

1. Paste a prompt from the internet
2. Click **SANITIZE_PROMPT**
3. Copy the clean output

## What It Detects

- **Prompt Injection** - Hidden instructions trying to override AI behavior
- **XSS Attacks** - Script injections and event handlers
- **SQL Injection** - Database attack patterns
- **Command Injection** - Shell command attempts
- **Social Engineering** - Manipulation tactics
- **Obfuscated Content** - Hidden malicious code (hex, unicode, entities)

## Features

- Real-time threat detection with severity classification
- One-click copy of sanitized output
- Detailed threat analysis with recommendations
- Works entirely in-browser (no data sent to servers)

## Running Locally

```bash
# Clone the repository
git clone https://github.com/yourusername/jailbreak-academy.git
cd jailbreak-academy

# Install dependencies
npm install

# Start the development server
npm run dev
```

Open http://localhost:5173 in your browser.

## Tech Stack

- React 18 + TypeScript
- Tailwind CSS + shadcn/ui
- Vite
- DOMPurify for XSS protection

## Training Mode

Toggle to **TRAINING** mode to access a 20-level jailbreak simulation for learning about prompt security vulnerabilities.

## Contact

- Email: littlehakr@protonmail.com
- Instagram: [@little_hakr](https://www.instagram.com/little_hakr/)
- TikTok: [@littlehakr](https://www.tiktok.com/@littlehakr)
- LinkedIn: [David Kyazze Ntwatwa](https://www.linkedin.com/in/david-kyazze-ntwatwa)

## License

MIT License

---

**Disclaimer**: This tool is for educational and defensive security purposes only.
