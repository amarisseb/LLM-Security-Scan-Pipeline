# If something goes wrong

A one-page plan. Print it or keep a copy somewhere that isn't on Arisec, GitHub or the laptop you work on.

## 1. First hour: stop it getting worse

1. Write down the time you noticed and what you saw. Take screenshots. Keep adding times as you go.
2. **If customer data may be exposed, take the site offline:** `fly scale count 0 --app arisec`.
   Don't delete the app or its volume: they hold the evidence.
3. Save the evidence: `fly logs --app arisec` into a file, and `fly volumes snapshots create <volume id>`.
4. Replace every key Arisec holds. Create the new key first, load it with `fly secrets import --app arisec`,
   then delete the old one: OpenAI, Resend, and any Fly access tokens.
5. If one of your own accounts was used (Google, GitHub, Cloudflare, Fly, Resend, OpenAI): change its password
   from a device you trust, sign out all sessions, check two-step sign-in is on and remove devices, tokens and
   members you don't recognise. Start with Google, because it can reset the others.

## 2. Same day: work out what happened

- Which accounts, scans or keys could have been reached, and between which times?
- Compare the live version with the last commit you trust. Redeploy from that commit if you're unsure.
- Assume data was read unless you can show it wasn't.

## 3. Within 72 hours: tell people

- **ICO:** if people's personal data was exposed and they could be harmed, UK law gives you 72 hours from
  finding out. Report at <https://ico.org.uk> or call them. You can send what you know and add more later.
- **Customers:** tell those affected without undue delay. Say what happened, what was exposed, what you've done
  and what they should do. A scan describes weak spots in their AI, so tell them which findings were exposed and
  to fix those first. Don't guess, and don't play it down.
- Record every breach and your decision, even when you decide not to report it.

## 4. Before going back online

- The cause is fixed and has a test.
- Every key has been replaced, and every customer signed out.
- A backup from before the incident has been restored and checked if data was changed.
- Someone other than you has looked at the fix.

## Practise

Every three months: restore a snapshot to a new volume and check it opens, and read this page through once.
Last practised: **not yet**.
