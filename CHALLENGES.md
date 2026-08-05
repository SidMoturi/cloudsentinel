# Challenges

CloudSentinel had a bunch of design decisions where there wasn't a clean right answer. These are the five biggest ones. What the problem was, how I worked through it, and why I chose that path over the alternatives.

---

## 1. Depth vs. breadth: what should the tool actually check?

**The problem**

Early on, I had to pick a direction. Write a bunch of shallow checks across a ton of AWS services, or go deep on just a handful of them. Both seemed reasonable at first.

**How I overcame it**

I looked at what actually causes breaches. It's usually the same handful of things over and over, public storage, over-permissive identity, open network access. A tool with ten shallow checks looks impressive but misses the stuff that actually gets companies hacked. Five checks done well catches the important misconfigurations which actually matter.

So I went deep on five services, S3, IAM, EC2, security groups, and RDS, and skipped Lambda, CloudFront, and the rest for now. Even though I was gonna neglect them for v1, I made sure to add them to the future scope of the project.

**Why this choice and not the other**

I felt that, for the objectives of my project, a tool that goes deep on the most common misconfigurations and targets high-impact stuff is more useful than one that provides information on a large range of services but skims everything.

---

## 2. Deciding what actually counts as a misconfiguration

**The problem**

Not everything that's technically "wrong" is worth flagging. I almost built a check for unencrypted S3 buckets, which sounds like an obvious win, until I remembered AWS has encrypted every new bucket by default since 2023. That check would've fired on basically nothing, and when it did fire, there was probably a good reason.

**How I overcame it**

I stepped back and asked what the tool is actually for. It's supposed to catch human error, stuff someone actually messed up or forgot, not flag things that are just technically imperfect. That cleared things up fast. A public bucket is someone's mistake. Using default encryption instead of a customer-managed key is just a choice, not a screwup.

So I killed the encryption check and put that time into things that are actually mistakes, like wildcard admin permissions, open SSH, and public databases.

**Why this choice and not the other**

A noisy scanner trains people to ignore it. If half the findings are things you can't or shouldn't do anything about, people stop trusting the tool entirely. A short list of real problems beats a long list padded with junk.

---

## 3. When a finding is correct but not always actionable

**The problem**

One check flags any IAM user without MFA. Makes sense for humans logging into the console, since a password by itself can get phished. But a lot of IAM users aren't humans, they're service accounts that only ever use access keys and never touch the console. Flagging one of those for missing MFA is technically true and completely pointless.

**How I overcame it**

I had two options. Make the check smarter so it only flags users who actually log into the console, or keep it simple and just show people the facts so they can decide for themselves.

I went with the second one. Every user without MFA still gets flagged, but if you open the finding, you see whether it's ever used a console password, whether it's access-key-only, that kind of thing. From there it's obvious to the person whether it actually applies to them. I didn't want the tool making that call on its own.

**Why this choice and not the other**

Making the check "smarter" means guessing at intent from incomplete info, and guessing wrong in either direction is worse than just laying out the facts. Whether a finding actually matters for a specific account is a call the people who run that account should make, not the tool.

---

## 4. Making the security score honest

**The problem**

CloudSentinel gives the whole account a score from 0 to 100, and every finding subtracts points. I added a check for default security groups, which is a real but minor issue that shows up in every single region. The score dropped straight to zero. The account looked like a disaster when really it had one actual problem and one habit repeated across regions.

**How I overcame it**

Turned out the same issue was firing once per region, something like 17 to 20 near-identical findings, and each one was dinging the score separately. One decision was basically getting punished 17 times over.

I had three ways to fix it. Cap how much any single issue can hurt the score, rework the scoring formula, or just collapse repeated findings into one. I went with collapsing them, since it fixed both the messy findings list and the broken score at once. And I only did that one fix, not all three.

**Why this choice and not the other**

Doing all three would've overcorrected and made the scoring logic a mess to reason about. When you stack a bunch of fixes on one root cause, you lose track of which one is actually doing the work, and the whole thing gets harder to trust and explain. So I fixed the actual root cause and left it there.

---

## 5. Knowing what the tool could not see

**The problem**

CloudSentinel checks for IAM roles with wildcard admin access. Most of the time that happens because someone attached the AWS-managed AdministratorAccess policy. Problem was, the scanner was only pulling the names of attached policies, not what's actually inside them. So it would look at a role with AdministratorAccess sitting right there and say "no problem found," even though that role had full admin rights.

**How I overcame it**

I could've shipped it as-is and just noted the limitation somewhere, or gone back and fixed the scanner to actually pull the full policy contents first.

Shipping it broken felt wrong. Telling someone "no admin access found" while an admin role is sitting right there is worse than not checking at all, because it gives false confidence. So I rebuilt the scanner to fetch the full contents of every attached policy and rewrote the check to use the real data.

**Why this choice and not the other**

The worst thing a security tool can do is tell you something's fine when it isn't. I'd rather push a feature back than ship one that lies to people. Fixing the scanner also made it more capable for every future check that needs to look inside a policy, so it wasn't wasted effort either.

---

## What these have in common

Adding more checks is easier than figuring out which ones actually matter. Flagging everything is easier than deciding what's worth flagging. Stacking fixes is easier than finding the actual root cause. Most of what makes CloudSentinel a tool I trust came down to doing less, but doing it right.
