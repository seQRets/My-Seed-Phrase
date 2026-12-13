# My Seed Phrase

The app lives in this directory (GitHub: seQRets/My-Seed-Phrase — renamed from
BIP-39_Checksum, old slug redirects). Live at https://myseedphrase.app via
GitHub Pages (main, /root). Copyright Toothjockey LLC, MIT.

## What this is

A BIP-39 tool with THREE independent panels, each doing one job and each owning
its own seed field. There is deliberately no shared box: a seed made in one
panel never appears in another. Under the safety guide sits "What do you want to
do?" and three collapsed <details> behaving as an accordion, since they are a
choice rather than a checklist. In order:

  1 "Make a new seed"  (tab: Create)  #makepath  — length select + Generate,
    result in #gseed. Draws entropy whole (crypto.getRandomValues -> makeSeed ->
    entropyToWords), so it touches none of panel 3's machinery and shows no
    endings: someone who pressed Generate wanted a seed, not a lesson.
  2 "Roll your own randomness" (tab: Roll) #dicepath — the dice flow, result in
    #dseed.
  3 "Finish a seed you already have" (tab: Finish) #finishpath — the older
    machinery: #in takes words IN as well as putting them out, with the verdict,
    the endings grid (#out, inside the panel) and the strength meter.

Panels 1 and 2 share resultField(prefix), a small component giving each field
its own blur/eye, copy, QR and fingerprint. Their textareas are readonly: they
only ever show a seed, so there is no hand-editing one. Panel 3 keeps its own
older code because its field does a different job.

INVARIANT 7 NOW GOVERNS THREE FIELDS. scrubDerived() is the load-time scrub and
reaches all three; each panel's own Clear (#gclr, #diceclr, #clr -> scrubFinish)
must reach ONLY its own panel. Wiring a panel's Clear to scrubDerived() empties
the other two, which is exactly the bug this layout exists to avoid; verify.js
asserts it.

Path 2 (dice): choose a target size, type rolls, and the ladder unlocks as the
rolls arrive — 50/62/75/87/100 rolls for 12/15/18/21/24 words, being
ceil(bits / log2 6). The button always offers the largest size the rolls
justify and never the size merely asked for. Rolls are hashed (SHA-256 of the
ASCII digits, the common dice-entropy convention, so a wallet deriving it the
same way reproduces the same seed), the leading bytes become the
entropy, and entropyToWords() appends the checksum. THERE IS NO ENDING TO PICK
in this flow and never should be: the rolls supply every entropy bit, so the
last word is already determined. Offering the endings card here would overwrite
the last 7 bits with browser randomness and destroy both reproducibility and
the reason someone chose dice. assessRolls() reads the rolls before they are
hashed — see invariant 13.
   The dice Q&A must keep EXPLAINING this, not just asserting it. Two readers in
   a row hit the same wall: panel 3 teaches that the last word is not a free
   choice, so "all 12 came from your dice" reads as a contradiction. The
   resolution is that dice throw the randomness UNDERNEATH the words, not the
   words: 128 answers, then 4 more worked out from them, read off eleven to a
   word. Never reduce that back to the bare claim.
   Do NOT add an 11-word stop to the dice ladder, however it is dressed up. It
   sounds helpful and it costs: the last 7 answers stop coming from the dice
   (hand-picked they are guessable; picked at random they come from the very
   generator the roller was avoiding), and the throws alone no longer reproduce
   the seed, which is the wallet cross-check the route exists for. The safe
   version of the same curiosity needs no feature and is now in the Q&A: drop
   the last word, paste the other eleven into panel 3, and the dice word is one
   of the 128 it lists.
   The roll counts on the size buttons are MINIMUMS, shown as "50+ rolls" and
   so on: 50 is the floor for 12 words, not a number to hit and stop at.
   Throwing past it is fine, and wise with a doubtful die, because a lopsided
   die gives less than log2 6 per throw. But extra throws cannot lift a seed
   past its own length. Twelve words hold 128 bits by format and the page keeps
   only the first 16 bytes of the hash, so 100 throws make a 12-word seed
   exactly as strong as 50 fair ones. The owner once believed that 12 words from
   100 rolls beat 24 words from 100 rolls, which is backwards: 128 bits against
   256. Never write copy implying more rolls make a given length stronger. The
   dice Q&A says so, and points anyone wanting more at more words.

## Architecture

index.html is the entire site (~205 KB): wordlist, CSS, JS, an embedded
kazuhikoarase/qrcode-generator (MIT, verbatim), and in-file secp256k1 +
RIPEMD-160 (see invariants). No build, no dependencies, no backend.
verify.js (repo root) is the external test harness — single file, no deps.
Other files: README.md, SECURITY.md, LICENSE, CNAME, .nojekyll,
BIP-39-logo.svg (source of the inlined header mark + favicon),
.well-known/security.txt, .gitignore, CLAUDE.md, .githooks/pre-push,
SHA256SUMS.txt (generated) and scripts/update-csp-hashes.mjs, which generates
it. The script is plain Node with no dependencies, the same rule as the page,
and is SHARED VERBATIM with My Passphrase: verify.yml compares it with the
sister's copy, so a fix lands in both or CI says so. Since v1.8.6 (the external
review by @deanrie, PRs #1-#4): .github/workflows/verify.yml, deploy.yml and
release.yml, .github/dependabot.yml, and docs/releases/vX.Y.Z.md, one notes
file per release.

## Invariants — do not break

1. Zero network. CSP is default-src 'none' with one addition, img-src data:
   (the favicon), and connect-src 'none' spelled out although default-src
   already covers it, because a network request is the one thing this page must
   never make. verify.js fails any CSP naming a network origin. The page makes
   one request: itself. Inline SVG/data: only. <meta name="referrer"
   content="no-referrer"> as well: nothing is fetched, but a click on a footer
   link is still a navigation.
   SCRIPT IS PINNED, NOT PERMITTED. script-src names each of the three inline
   <script> blocks by the SHA-256 of its own text; there is no 'unsafe-inline'.
   The hashes are GENERATED — after ANY edit to index.html run

       node scripts/update-csp-hashes.mjs

   which rewrites the pins and SHA256SUMS.txt (--check reports without writing).
   Never hand-edit a pin. A stale one is not a degraded page: the browser
   refuses that whole block, so the page draws normally and the tool does
   nothing at all, which is exactly how it looks when it is working except that
   it isn't. Confirmed by deliberately altering one character inside a block:
   Chrome reports "script-src-elem blocked inline" and calculate() is undefined.
   NO INLINE EVENT HANDLER MAY EXIST IN THE MARKUP (onclick="…" and friends). A
   hash covers a script block and nothing else, so a handler would need
   'unsafe-hashes', which hands back what the pinning bought. Handlers go in
   addEventListener inside the main block. Both the script and verify.js refuse
   one. verify.js recomputes the hashes ITSELF rather than trusting the script
   that wrote them, asserts SHA256SUMS.txt matches index.html, and listens for
   the browser reporting a policy violation on both origins — a blocked script
   is reported by the browser, not the page, so it reaches no console the page
   can see.
2. No Math.random() anywhere. crypto.getRandomValues with power-of-two
   masking; makeSeed()/randomIndex() assert their preconditions and throw.
   The self-test's "Phrases it generates for you" runs makeSeed(), the path
   Generate actually takes, at every length. Until v1.8.7 it ran the older
   randomWords() + candidates() route that Generate had stopped using, so the
   button itself went unchecked; randomWords() is gone, and --calibrate draws
   its own words inside verify.js.
3. Wordlist byte-identical to official BIP-39 English:
   sha256(WORDS.join("\n")+"\n") =
   2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda.
4. assess() is byte-identical (sha fe7d49ab746ea176…, 2670 bytes) — verify.js
   tripwires on it. If you change it deliberately: run node verify.js
   --calibrate, confirm false alarms stay near zero AND every hand-picking
   pattern is caught, then update the pinned hash. Never skip this.
4b. The page self-test covers what CAN be pinned. The dice route is
   deterministic, so it is held to a vector (rolls "123456"x9, sha256
   edceb2d8…, "…chimney bullet") and cross-checked against candidates(), the
   path the standard's own examples already verify. Randomness cannot be
   covered this way and is not: a copy with an honest wordlist and honest
   arithmetic but a rigged generator still reads 15 of 15, which is why step 5
   of the in-page guide says so and points at the download hash instead.
   Aim that limit correctly. crypto.getRandomValues is the OS CSPRNG and is
   sound — never write copy implying the generator itself is doubtful, which
   v1.6.8 and v1.6.9 did ("you cannot check its randomness", right under the
   Generate button). The unprovable thing is FILE PROVENANCE: that this copy is
   the published one. Say that, and point at the fingerprint that settles it.
   Dice are a complement to path 1, not an indictment of it.
5. The ONLY hand-rolled crypto is secp256k1 + RIPEMD-160 for the display-only
   master fingerprint (no browser API exists). Both are vector-pinned by the
   page's own self-test (RIPEMD vectors, secp G, BIP-32 vector 1 → 3442193e,
   abandon×11+about → 73c5da0a). Never add more hand-rolled primitives.
6. RELEASE COUPLING: every index.html change requires a new tagged release
   (vX.Y.Z) publishing the file + its SHA-256 — README step 1 tells users to
   STOP on hash mismatch, so an unreleased edit breaks honest users. Since
   v1.5.1 the footer prints the version (<div class="r">vX.Y.Z · RUNS
   OFFLINE</div>), so a release bumps THREE things: the tag, the published
   hash, and that in-page string. Bump the string FIRST — changing it changes
   the file and therefore the hash you publish. It is the only place the
   version appears. Notes live in docs/releases/vX.Y.Z.md: a one-line
   summary, "## New"/"## Fixed" in plain English, "still passes 15 of 15".
   release.yml appends "## Verify your download" with the hash itself, so the
   notes never carry a hand-typed one. Current release: v1.8.7.
7. Blur rule: anything the generator produces is born hidden (complete AND
   partial seeds); typed words are born visible, PASTED OR DROPPED ONES ARE
   BORN HIDDEN (until v1.8.7 a paste of eleven words sat on screen in clear the
   moment it landed; a paste has nothing to watch being typed, so it is treated
   like the generator's output, in panel 3 and the roll field alike, the class
   going on before the text so not one frame shows it), but typing NEVER lifts a blur
   already engaged — a box hidden when typing began stays hidden, so a
   passer-by cannot read the entry; state carries through completion;
   the eye flips it. QR + fingerprint appear only when the phrase is complete.
   The QR modal always opens blurred, reveal is never sticky, canvas wiped on
   close. Fingerprints are never blurred (identify, can't open).
   HIDDEN MEANS DOTS, NOT A SMUDGE OF THE LETTERS. Until v1.8.7 a hidden field
   drew its real letters as transparent text under a soft text-shadow. That
   reads straight back: matching a screenshot of the hidden box against all
   2048 words, rendered and smudged the same way, recovered 12 words of 12 and
   24 of 24, checksum valid, for a generated seed and for typed words hidden
   with the eye. Even the heavier .9em smudge My Passphrase keeps as a
   fallback read 12 of 12. A short word list and a monospace grid are exactly
   what makes this easy. So, as in My Passphrase v1.20.0,
   -webkit-text-security:disc turns every character into the same dot, SPACES
   INCLUDED, under a light .22em shadow so the box still reads as full. All a
   screenshot shows is how many characters there are. verify.js renders each
   field hidden with a real seed and with same-length filler and requires
   identical pixels (and different pixels when shown, so the screenshot is
   known to be of the field). Browsers without text-security (Firefox before
   114) get the old heavy smudge, which is readable; that is a known gap,
   shared with the sister app. Never go back to drawing a secret's real glyphs
   in any "hidden" state. The QR's blur(14px) is a different case and was not
   broken: it is about two modules wide, far heavier for its detail than the
   text smudge was, but it was not attacked either, so treat it as unproven.
   EVERY SEED FIELD CARRIES autocomplete="off", and not for autofill. Without
   it Chrome writes the field's contents into the session file in the profile
   (Default/Sessions, UTF-16), readonly or not, filled by script or not. #gseed
   and #dseed lacked it until v1.8.7 and their seeds stayed on disk after the
   browser closed. verify.js asserts the attribute on every <textarea>, and
   at the end of the run closes Chrome and searches the profile, with a
   planted field lacking the attribute that must turn up, or the search proves
   nothing.
   Seed words written into the page as TEXT carry translate="no": the endings
   grid, the note naming the chosen ending, and the fingerprints. A browser
   translating the page sends that text off to be translated and shows a
   BIP-39 word in another language, which is the wrong word. Form fields are
   never translated. The status and invalid-word lines NEVER ECHO A WORD: one
   that is not on the list is named by its place ("Word 3 is not a BIP-39
   word"), because the box above may be hidden and a misspelt word of a seed
   is most of that word. Until v1.8.7 they spelled it out in clear right under
   the dots.
   Coming back
   via the back button re-blurs whatever is in the box and wipes the QR, and
   erases nothing — the eye puts it back. Closing a panel is different and does
   erase: folding one shut with its own tab button, or opening another panel,
   runs that panel's own Clear (clearMake / clearRoll / clearFinish, the same
   functions its Clear button is wired to, so the two can never drift apart).
   The owner asked for this twice; a blurred seed left in a folded-away panel is
   still a seed on screen for whoever opens the tab next. It is a real trade: a
   stray press on a tab button destroys a seed someone is half way through
   copying out, and 100 dice rolls with it, so the copy under a generated seed
   and the Q&A both say so plainly. Do not quietly soften this back to blurring.
   Setting .open fires each panel's own toggle event, so the open branch only
   sets .open = false on the others and the close branch does all the wiping —
   one code path. Toggle is queued, not synchronous: a test that opens two panels
   inside one task lets the first handler close the second, so the harness ticks
   between opens.
   A copy saved with File → Save Page As serializes the live DOM but not the
   seed, so the page reconciles with the box's actual content at load — an
   empty box sheds any serialized state. Reconciling is not enough on its own:
   everything derived from a seed is written into the document, including the
   note naming the chosen ending (a real seed word) and the master
   fingerprint, and hidden text is still text in a saved file. scrubDerived()
   therefore CLEARS those values rather than hiding them, and runs both on
   Clear and at load. verify.js plants a seed word and a fingerprint in its
   /snapshot page and fails if either survives the page opening. Never add a
   place where a seed-derived value is written into the DOM without adding it
   to scrubDerived() — the entropy bar was one such place, carrying the last
   seed's band and score in an inline style until v1.6.8.
   Note the limit the scrub cannot cross. Save Page As writes the live DOM, so
   the file created at that moment holds whatever was on screen: the chosen
   ending, the note naming it, the fingerprint, and the marked chip in the
   endings grid. The scrub runs when that file is next OPENED, not when it is
   written, and a backup, a cloud sync or a text editor reads the bytes rather
   than the render. So say "sheds them on opening", never "a saved copy carries
   none". verify.js plants all three carriers in /snapshot — the note, the
   marked chip and the fingerprint — and matches each as a whole element or
   sentence, never as a bare word: every BIP-39 word is in the embedded list,
   so a bare-word search can only ever pass. The same trap bit the dice
   read-out: the first sentinel planted for it was a sentence the page's own
   script contains as a string literal, so it matched the <script> tag and the
   check could only ever pass. Plant a sentence the page BUILDS at runtime, and
   note the source-collision check that now guards every sentinel.
   The dice flow adds its own derived nodes — the roll count, the quality
   read-out, the stale and repeat-generation warnings — all cleared by
   scrubDice(), which scrubDerived() calls. The rolls themselves never reach a
   saved file, because a textarea's value is not part of the document.
   Modal layout: fingerprint sits directly under the QR (outside .qrbox, so the
   blur never covers it), the download warning directly under that, then two
   sentences with the longer explanation folded into a <details>. The card is a
   panel, not a page — keep it short. The disclosure MUST keep saying that a
   phone shows numbers rather than words, and that those numbers are the words:
   a scanned SeedQR reads as 48 unexplained digits and looks exactly like a
   broken export, which cost a real user an evening. .qrveil scrolls and .qrcard uses
   margin:auto, because a centred flex item taller than the screen has its top
   clipped unreachably, which puts the close button off a phone.
8. CNAME (myseedphrase.app) and .nojekyll must never be deleted.
9. The dice route defaults to a 12-word seed / 50 rolls — 100 rolls is too
   big an opening ask, and the longer seeds still unlock as you keep rolling.
   That default lives in THREE places which must agree: the "on" class in the
   size buttons, `let diceTarget`, and the `setDiceTarget(n)` init call. The
   init call wins, so changing only the first two looks right in the file and
   does nothing on the page.
   The generate selector states the OUTCOME ("12-word seed"), never the
   arithmetic — its option VALUES stay 11/14/17/20/23, which is what every
   calculation and every check reads, so the labels are free to change but the
   values are not. Both generate buttons relabel from the selector via
   setGenLabels() off CFG, so they cannot drift out of step with it. The Q&A
   refers to them as "the shorter one" / "the longer one" rather than by a
   fixed name, since the names now move.
   "Verify this page" sits inside step 4 of the six steps, where the
   instruction to press it is, with its results card directly under the steps
   rather than below the seed card.
9a. Scrolling: each panel keeps its field directly under its own buttons, so
    pressing one needs no scrolling at all and the page must NOT move. The one
    exception is panel 3's endings, which appear below its field: asking for them
    scrolls to them (revealResults anchors on #out). Opening a panel must move
    nothing either. verify.js asserts all three.
9b. Never name a particular hardware wallet in user-facing copy, in the README,
    or in release notes for the dice route. The only permitted framing is that
    support for dice entropy in wallets is an incentive for many people to roll
    their own. Describe SHA-256-of-the-digits as the common convention, never as
    a named product's, and state interoperability conditionally ("a wallet that
    derives it the same way"). The reason for that hedge CHANGED on 8 Sep 2026:
    the convention is now confirmed against real hardware (see Standing items),
    so the hedge is no longer about an untested claim. It is because one device
    is not a survey and another wallet may take dice a different way. Keep the
    conditional phrasing; do not upgrade it to a promise about wallets in
    general. The SeedQR wallet list in the README is the exception to the naming
    rule: it predates this and rests on its own real-device test.
10. Candidate list reads top-to-bottom then left-to-right (CSS columns:9rem,
   not a grid). No horizontal overflow 320–1440px. Tooltips are pinned to the
   viewport below 560px: the bubble is nearly screen-width and its trigger
   moves, so it cannot hang off the trigger. Opening a path scrolls it to the
   top of the view (scroll-margin-top on .path keeps it off the edge), because
   the body unfolds tall enough to push the seed box below the fold and leave
   the buttons and the box they fill in different screenfuls. Called straight
   out, NOT in requestAnimationFrame: scrollIntoView flushes layout itself, and
   a frame callback queued while the tab is hidden fires whenever the tab is
   next looked at, jerking the page then. prefers-reduced-motion turns the
   page's smooth scrolling off.
11. Copy register: plain English for a scared seed-phrase holder, not an
    engineer. No "network request/entropy bits/hash/CSP" in user-facing copy;
    a bit is "one yes-or-no answer"; honest about limits, never reassuring
    marketing. Auditor-facing README sections (calibration, randomness
    internals) keep their precision. No keyboard shortcuts (removed
    deliberately). Minimal repo: ask before adding any file.
    WORDS BELONG IN THE Q&A AND TOOLTIPS, NOT THE INTERFACE, unless they are
    needed at the moment of action. v1.7.3 cut the prose on screen roughly in
    half (708 -> 387 words in the working state) by moving every explanation of
    WHY into the Q&A, which already carried most of it, and leaving the
    interface to say only what a thing IS. Before adding a sentence to the
    interface, ask whether it is a Q&A answer wearing a disguise. Two things
    that stay: warnings at the moment of exposure, and any gloss for a term the
    UI itself shows.
    A warning must not assume a step the interface never gave. The dice warning
    said "destroy the paper once the words are written down" while nothing on
    screen had told anyone to write the rolls on paper; that half moved to the
    Q&A, where the workflow is actually described.
12. Anything that puts the seed somewhere it outlives the tab must say so, in
    the register of the clipboard warning. Copying may warn after the fact —
    a clipboard entry fades — but saving must not: the download button writes
    nothing on the first press. It shows the warning in red (--red-ink, not
    the dim .hint colour), names the file, says the picture IS the seed, warns
    that downloads folders are often synced to iCloud or OneDrive, and waits
    for a second press on "Save it anyway". That button is deliberately NOT
    focused, so a reflexive second Enter cannot save the file. Closing the
    modal forgets the acknowledgement, like every other reveal here.
    Since v1.8.6 a copy is cleared from the clipboard 60 seconds later, if the
    window kept focus and nothing else was copied (the page never reads the
    clipboard: that needs a permission prompt). Only Chromium lets a page write
    to the clipboard outside a click; Safari refuses the clear silently. So the
    copy names "Chrome and Edge" and says Safari does not. Never promise the
    clear unconditionally. It cannot reach a clipboard history that already
    kept its own copy (Windows keeps one if asked), so the copy says that too.
    The warning is one string, COPIED, shared by every copy control. Confirmed in headless Chrome with the timer
    shortened: cleared when you stay, left alone after a copy or a blur.
13. The page refuses to be framed. frame-ancestors only works as a real HTTP
    header and GitHub Pages cannot send one, so a pre-paint script checks
    window.top !== window.self, fails closed, and withholds the tool. The
    warning carries NO link — a frame can be sandboxed so links cannot escape,
    and an address you type yourself is the one that cannot lie.
    The guard is structural, not only a stylesheet: a FRAMED const gates
    calculate(), openSeedQR(), pickAtRandom() and both generate handlers, so a
    selector edit that stops the hiding cannot hand back a working tool. Note a
    cross-origin parent can NOT strip the page's CSS or read its DOM — that is
    not the threat. The threat is our own future edit. Framed with scripting
    off the guard cannot fire at all, but nothing runs either, so the tool is
    inert rather than working.

13. The roll string IS the seed, one step earlier. Anyone holding it re-derives
    every word for ever, on any machine, so it gets what the seed box gets: its
    own blur and eye, re-blurred by anything that brings the page back, never
    erased, and everything worked out from it scrubbed by scrubDice(). Say so in
    the copy before they start typing, not after — people jot dice results on
    paper as if they were scratch working.
    The instruction AND that warning live in the dice panel's SUBHEADING (the
    .pathsub inside its <summary>): "Roll a six-sided die and type each result
    below. Keep these numbers secure, as they reveal the seed phrase." Two homes
    were tried first and both failed. A box above the field sat between the
    instruction and the field, so "type each result here" pointed at nothing.
    The roll field's PLACEHOLDER looked tidier but a placeholder does not scroll:
    at 390px it was clipped after two lines, so the warning, which came last,
    never reached a phone at all. The subheading is ordinary text, so nothing
    clips it, and being in the <summary> it is read before the panel even opens.
    No roll count in the instruction: the size buttons already say "50 rolls",
    and the old "A 12-word seed needs 50 rolls" line only repeated them.
    The placeholder is now just a format hint, "Enter your die rolls here.
    431256…", in --muted (--dim measured 4.49:1 on the old palette; it clears
    4.9:1 on the Porcelain field, so either would now do). It
    still wraps past the field at 320px, as the older, longer one did. Cosmetic,
    since it carries nothing that matters. The 🎲 sits in the subheading,
    aria-hidden so a screen reader reads the instruction, not "game die".
    verify.js asserts the warning is in the subheading and inside the <summary>,
    matching by MEANING (mentions the seed, and that the numbers need guarding),
    so a rewording passes and dropping it fails.
    The roll field's eye is offered from the START, not only once a roll is
    typed. It used to appear on the first keystroke, so the field could not be
    hidden before the first number went in, and the owner, looking at an empty
    field, reasonably concluded there was no blur at all. Typing never touches
    the blur, so a field hidden first stays hidden while the rolls go in; the
    placeholder stays crisp under it (#rolls.shield::placeholder). verify.js
    asserts both.
    The .dicewarn CSS class is SHARED by the stale, weak-rolls and repeat-
    generation warnings (#dicestale, #diceweak, #diceagain). Deleting the rule
    when the standing box went stripped the red off all three, including the one
    that gates a faked-roll generate, and none of the 71 checks then in the suite
    noticed. Search a class before deleting its rule. verify.js now asserts all
    three keep a solid border.
    Name bad input by CHARACTER, never by UTF-16 unit: an emoji is two units, and
    split("") reported one pasted die as two replacement marks. Spread the string
    ([...s]) instead. diceRolls() keeps only ASCII 1-6, so this was only ever the
    error message, never the entropy.
    assessRolls() is the only place a faked roll can still be caught. Hashing
    whitens completely: "444…" and a real sequence produce output that looks
    equally random, so assess() downstream reports a flawless phrase either way.
    It takes the tightest of four upper bounds — face distribution, shortest
    repeating block, gap distribution between consecutive rolls, and the ceiling
    — and its FLAGS, not its bit count, gate a generate. Never gate on the bits:
    over 50 rolls the count reads low from sample size alone (genuine rolls
    measure as little as 0.85 of what the seed formally needs), so testing it
    against the requirement stops honest rolls at the shortest length every
    time. Calibrated like assess(): ~0% false alarms at every length, every
    faked pattern caught. Changing it means re-running both halves.
    A flagged generate follows the download gate — first press writes nothing,
    names what is wrong, and waits for a separate "Make it anyway" button that
    is deliberately NOT focused; editing the rolls withdraws the
    acknowledgement.
    A longer seed is a DIFFERENT seed, not an upgrade: rolling on from 50 to 100
    shares not one word with what came before. The copy must kill that
    assumption on sight, because someone who assumes otherwise ends up holding
    two seeds and trusting the wrong one.

## How to verify + release

    node verify.js            # 85 checks: drives real Chrome headless, checks
                              # the page against an INDEPENDENT BIP-39 +
                              # fingerprint implementation, both origins,
                              # layout 320/390/1440, blur semantics,
                              # no-scroll-on-generate, links, frame guard
                              # (including a sandboxed frame), blur-on-return,
                              # close-mid-open, the two-press download gate,
                              # modal reachable on a short screen, and the
                              # frame guard holding with its CSS defeated, and
                              # the panel explaining a SeedQR's digits,
                              # hidden fields showing nothing but their
                              # length, and nothing left in the Chrome
                              # profile on disk once the browser closes
    node verify.js --calibrate  # only when assess() changes

Page self-test must read 15 of 15 (file:// and http).
Release: bump the footer version → run node scripts/update-csp-hashes.mjs →
write docs/releases/vX.Y.Z.md → commit → push → watch CI and the deploy FOR
THAT COMMIT (not just "built") → live hash == local → annotated tag vX.Y.Z with
the hash in its message → push the tag → release.yml publishes → fetch
releases/latest/download/myseedphrase.html (200 AND the hash) and run
`gh attestation verify` on it.

Since v1.8.6 the RELEASE IS MADE BY .github/workflows/release.yml, not by hand.
Never run `gh release create` for a tag the workflow will see: whichever runs
second fails, and a hand-made release carries no provenance attestation. The
workflow refuses unless the footer string equals the tag and SHA256SUMS.txt
matches index.html, uploads index.html as myseedphrase.html plus
SHA256SUMS.txt, signs the asset through Sigstore, and checks the latest-download
link afterwards. The manual commands below are the fallback for a broken
workflow only.

The script runs AFTER the version bump and before the commit, every time. The
bump changes index.html, so it changes the file's own hash and SHA256SUMS.txt
with it. (It does not move the script pins — the version string lives in the
footer markup, outside every script block — but run it anyway rather than
reasoning about which edits are safe. verify.js fails the release if you skip
it, which is the point.)

The asset must be NAMED myseedphrase.html, because both download links point at
releases/latest/download/myseedphrase.html. The repo file stays index.html,
since Pages serves it at the domain root. Do NOT try to rename it with gh's
hash syntax: `index.html#myseedphrase.html` sets the asset's display LABEL and
leaves the filename as index.html, which 404s both links the moment the release
becomes "latest". That happened in v1.8.2 and was caught only by fetching the
link afterwards. release.yml copies it under the right name; by hand, as a
fallback, copy the file to a scratch directory under that name and upload it:

    cp index.html "$SCRATCH/myseedphrase.html"
    gh release create vX.Y.Z "$SCRATCH/myseedphrase.html" --notes-file …

Then fetch releases/latest/download/myseedphrase.html and check it returns 200
AND hashes to the released file. The live site matching local is not enough:
these links live on GitHub, not on Pages, and fail independently.

verify.js runs page code through template literals, so a backslash in a regex
there is eaten by the literal before JS ever sees it: /\s+/ becomes /s+/ and
silently strips the letter s instead of whitespace. Double them (/\\s+/), or
sidestep it with a character class like /[ ]+/. This has bitten twice.

Run node verify.js before tagging, always. v1.5.2 shipped with 7 of its own
checks failing; six were the harness lagging behind new features, one was a
real bug that reached users.

.githooks/pre-push runs verify.js and refuses the push if it fails, but only
when the push carries index.html, verify.js, SHA256SUMS.txt or scripts/ — a
docs-only push is not worth 90 seconds. A tag push checks everything the tag carries, so cutting a release
always verifies. Override with --no-verify. It checks the files on disk, not
the commit being pushed, and says so when the working tree is dirty.

The hook is tracked, but git will NOT enable it on its own: a clone that ran
hooks straight out of the box would be remote code execution. So each clone
needs, once:

    git config core.hooksPath .githooks

The hook is the fast local gate; CI is the one nobody can forget to enable.
.github/workflows/verify.yml runs update-csp-hashes.mjs --check and verify.js
in headless Chrome on every push and pull request. .github/workflows/release.yml
does the release half of the checklist on a vX.Y.Z tag push: refuses unless the
footer string equals the tag and SHA256SUMS.txt matches index.html, uploads the
file under the asset NAME myseedphrase.html (a copy, never gh's file#label
syntax), writes the hash block into the notes (after docs/releases/<tag>.md if
present), then fetches releases/latest/download/myseedphrase.html and checks it
hashes to the released file. Watching the Pages build for the tagged commit is
still by hand; the release job does not deploy.
   verify.yml runs on pull_request, NOT pull_request_target: a fork's PR gets a
read-only token and no secrets, so a hostile PR cannot reach anything. Never
change that trigger. Every action is pinned to a full commit SHA, and GitHub
resolves a SHA anywhere in an action's fork network, so an "imposter" commit can
look official. When Dependabot bumps a pin, check the new SHA is the one the
official repository's tag points at before merging; that is a trust decision,
not housekeeping.
   deploy.yml publishes only index.html, CNAME, .nojekyll, security.txt and the
logo, and only after the checks pass on the same commit; then it fetches the
live page and security.txt and fails unless both are there. Two things the
review got wrong, found on the v1.8.6 push. (1) The deploy does NOT fail while
Settings → Pages → Source is still the branch: it succeeds and goes live, so
both deploys run on every push and whichever finishes last is what the site
serves. Switching the source to "GitHub Actions" ends the race. DONE 24 Oct
2026: the source is "GitHub Actions" and the branch build no longer runs; the
first Actions-only deploy (bbc2430) served v1.8.6 and security.txt. (2) From v4,
upload-pages-artifact leaves out every dot-file and dot-folder unless
include-hidden-files is true, and .well-known is one: the first deploy served
no security.txt while reporting success. My Passphrase has the same gap (its
security.txt 404'd after v1.18.0); fix it there in its own session.

Check `git config core.hooksPath` on a machine before trusting that the hook is
live. The flip side of tracking it: a git pull can now change a script that
runs on your machine at push time. Read the diff on that file like any other.

## Standing items

- Neither myseedphrase.app nor bip39checksum.com may ever lapse. The
  path-preserving 301 from the old domain was verified working (root,
  /.well-known/, www) on 2 Sep 2026.
- security.txt Expires: renew before 1 Aug 2027 (keep <1 yr per RFC 9116).
  Its contact rides on seqrets.app, which must stay registered for the same
  reason. Same season: seqrets.com (held by DropCatch, expires 2 Aug 2027)
  may drop — ~$59 backorder if wanted.
- Sister app: seQRets/My-Passphrase at mypassphrase.app (renamed from
  seQRets/Passphrase; the old slug 301s). Reciprocal linking is DONE, verified
  in both files on 8 Sep 2026: this footer links to https://mypassphrase.app and
  that footer links to https://myseedphrase.app. Do not add another — verify.js
  asserts an exact outbound-link count here, so a second one fails the harness.
- Real-device test DONE (2 Sep 2026): a generated SeedQR was scanned by a
  hardware wallet, imported, and the master fingerprint shown on-device matched
  the one on the page. The end-to-end claim the whole SeedQR feature rests on
  is confirmed against real hardware, not just against verify.js.
- Real-device test DONE for dice (8 Sep 2026): 52 throws made a 12-word seed
  here, the same throws were entered into a Krux wallet, which asks for them as
  plain 1-6 digits, and both the seed AND the master fingerprint matched. The
  SHA-256-of-the-digits convention is confirmed against real hardware, not just
  against verify.js. One device is not a survey, though: other wallets may take
  dice a different way, which is why the copy stays conditional. Krux is named
  HERE only — 9b still bars naming a wallet in the page, the README or release
  notes for the dice route.
- SIX outbound links, all pinned by verify.js: GitHub, Download, Donate,
  mypassphrase.app, step 1's asset link (the same href as the Download button,
  pinned twice on purpose) and step 1's link to the README anchor that carries
  the hash-checking commands. NO in-page links: the "Find my last word" jump
  went in v1.7.15, because the seed box it pointed down at is now the first
  thing under the guide. verify.js asserts inpage.length === 0.
  Footer row, in order: GitHub, Download, Donate (coinos.io/seQRets/receive),
  mypassphrase.app. The Download button and step 1's inline "Download the latest
  release" are the SAME href (releases/latest/download/myseedphrase.html, the
  asset itself, never the releases page), and verify.js requires that href
  exactly twice so the two cannot drift apart. Renaming the asset means changing
  both, the README, and the pin.
- URL.revokeObjectURL fires immediately after the download click. That favours
  the secret's lifetime over an old Safari quirk that can produce an empty
  file. Deliberate; revisit only if a real empty-download report arrives.

Design: two themes shared with the sister app, Porcelain (light, the default for
everyone) and Midnight (dark, pinned by the toggle; it persists; the OS
preference is deliberately not read), taken from My Passphrase v1.17.0 by ROLE,
not by name. Bitcoin orange #F7931A for fills and rules, system fonts only, and
≥4.5:1 for every text token on every surface it is USED on, not just the card.
   Boxes follow the sister app's: the route panels and the size tiles take the
   card's own surface (--panel) and a hairline (--line), NOT a grey fill; on
   grey, the card read as a stack of grey slabs. Every seed box, including the
   two a seed only appears in (#gseed, #dseed), is a field (--field,
   --fieldline): pale in light, sunk in dark. That is the ROLE of the sister
   app's "your passphrase appears here" box. They were briefly the card's own
   white, as read-only output wells, and on a white route panel a hairline was
   all that marked them; the owner asked for them to stand off the panel.
   That choice also carries the light accent: #B04F00 measures 4.72:1 on
   a selected chip over white, but only 4.23:1 over the old grey. If the panels
   ever go grey again, deepen --accent-ink (#A34900 clears it).
   Departures from the sister app, each for a reason:
   - Dark --dim is .53, not .48: the dice size tiles sit a layer deeper than
     anything there (a tile, on a route panel, on the card), and their roll
     counts measure 4.25:1 at .48.
   - --btnline stays: this app's 2px button edge at 3:1. The sister app has no
     such token; its buttons use a hairline.
   - The header glow is drawn on a page-wide box with the ellipse radii given
     directly, not on a centred min(1400px,160vw) box. That box is 624px wide on
     a 390px phone: it made the page scrollable sideways wherever
     overflow-x:hidden on <body> is not honoured, and failed verify.js's
     320/390/1440 layout check. Same light, same pixels, nothing past the edge.
   Accepted by the owner: the title's gradient in light fades from 5.3:1 to
   1.65:1 at the gold end, under the 3:1 large text wants. Two older soft spots
   predate the themes: the faded index on a chosen ending chip and the faded
   roll count on a selected size tile (opacity .7/.75 on accent text) measure
   2.85 and 3.10 in light.
   Dark cards use backdrop-filter, which makes a card the containing block for
   position:fixed descendants. A tooltip placed INSIDE a card would therefore
   stop being pinned to the screen below 560px (invariant 10), in dark only.
   Today the only tooltip is in the header and the SeedQR modal is a child of
   <main>, so nothing is affected; keep it that way or move the frost onto a
   layer behind the card.

Type scale: --fs-2xs .62 / --fs-xs .72 / --fs-sm .82 / --fs-md .95 / --fs-lg
1.15 / --fs-xl 1.35 rem, identical to the sister app so the two read as one
family. Reach for a token, not a number. Three things sit outside it on purpose:
the clamp() headings, which are fluid; relative em on glyphs and icons, which
should track whatever they sit beside; and the fixed px on the seed box (15px)
and the candidate chips (14px, index 11px), where a monospace grid has to stay
predictable — those are what invariant 9 measures at 320px, so moving them means
re-running the layout checks and expecting them to matter.

Local preview: .claude/launch.json defines "seedphrase" (python3 http.server on
port 8899, bound to 127.0.0.1). The file is gitignored, so a fresh clone does
not have it — recreate it before previewing. The sister app uses "passphrase"
on 8734, so both can run at once.
