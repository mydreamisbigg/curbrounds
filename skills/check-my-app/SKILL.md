---
name: check-my-app
description: Check what a healthcare app shows any visitor and rank the fixes. Use when the user wants an outside-in security check of a healthcare product they own or are authorized to check.
---

# Check my app

1. Ask for anything the user has not said: the domain, whether they own it or have the owner's permission, and which data the product handles (patient or member, provider, payer). Never assume any of the three.
2. Run `assess_public_posture`, then `generate_report` with the returned id.
3. Explain the top three fixes in plain language. If the user has the app's code open, offer to make the changes, and make none before they agree.
4. Say what was not checked: nothing behind login, no database rules, no code. A high score is not proof of security or HIPAA compliance.

If the domain ends in a hosting platform's name, such as `lovable.app`, suggest checking the custom domain as well.
Never ask for or pass patient information.
