# What We Built (the simple version)

## The problem

Bad guys on the internet send fake emails pretending to be someone you trust — like
your bank or PayPal — to trick you into giving away your password or clicking
something dangerous. This is called **phishing** (like "fishing" — they throw out
bait and hope someone bites).

## What our tool does

We built a robot detective. You hand it an email, and it looks for clues that the
email is fake, then gives it a **score from 0 to 100** — how "fishy" it is — plus a
list of exactly what looked suspicious and why.

## The clues it looks for

Think of it like a bouncer checking IDs at a door. It checks:

1. **Does the "envelope" match the letter?**
   Real mail servers stamp a hidden proof-of-identity on every email (like a wax
   seal). If that seal is missing or broken, that's suspicious.

2. **Is the reply address sneaky?**
   Sometimes the email LOOKS like it's from "PayPal," but if you hit reply, it
   secretly goes to some random stranger instead. Our tool catches that.

3. **Is the sender's name lying?**
   The email might say "PayPal Support" in big friendly letters, but the actual
   address underneath is something like `alerts@paypa1-secure.com` — notice that's
   a "1" instead of an "l". Sneaky!

4. **Do the links go where they say they go?**
   A link might show the text "paypal.com" but if you actually click it, it takes
   you somewhere totally different. Our tool checks the real destination, not just
   what's written on the label.

5. **Is there a scary attachment?**
   Files like `invoice.pdf.exe` are dressed up to look like a harmless PDF but are
   actually a program that can run on your computer. Bad news.

6. **Is the website brand new?**
   Real companies have owned their website for years. Scam websites are often
   registered just a few days before they're used. Our tool can check a website's
   "birthday" and flag ones that are suspiciously young.

## The "aha" trick we're proud of

Simple fake-detectors just check "does the word 'paypal' appear in the address?"
But scammers are smart — they'll write `paypa1` (with a "1") instead of `paypal`
(with an "l"), which fools that simple check completely.

So we built something smarter: we taught the computer to **count how many letters
are different** between two words — kind of like a spelling-mistake counter. If a
website name is *almost* exactly like "paypal" (off by just one sneaky letter), the
tool catches it anyway, even though the words aren't spelled the same.

## How you can use it

- **In a terminal:** type one line, get a report back in a few seconds.
- **On a website we built:** paste an email into a text box shaped like a fishing
  hole, click "Cast the line," and watch a fish grow bigger the more dangerous the
  email is. 🐟 → 🦈

## Why this is a good thing to show in an interview

It's not just "I followed a tutorial." Along the way we:
- **Found a real bug** (our first fake-detector missed a trick scammers actually use)
  and fixed it.
- **Found a second bug** (our first version only checked links in the email body, not
  who it was *from* — which is actually the most important part) and fixed that too.
- **Found a third bug** (our website-age checker was silently blocked by a security
  wall and returning wrong answers) and fixed that by using a better, official source.
- Wrote **29 automated tests** that double-check the tool still works correctly every
  time we change something.

That's the real story: not that it worked perfectly on the first try, but that we
noticed when it didn't, figured out why, and fixed it properly.
