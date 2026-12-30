# Changes / Zmeny

The guides, written from the code: [`docs/GUIDE_User_PIN_EN.pdf`](docs/GUIDE_User_PIN_EN.pdf) (English), [`docs/NAVOD_User_PIN_SK.pdf`](docs/NAVOD_User_PIN_SK.pdf) (Slovak).
Sources and the build script: `docs/src/` (`python3 docs/src/build.py`).

The version in the code is **3.3.5** (the green box OK, on top of 3.3.4). Earlier releases: 3.3.4, 3.3.3, 3.3.2, 3.3.1, 3.3.0, 3.2.0, 3.1.0, 3.0.0, 2.5.0, 2.0.0.
The base was 0.38.4 (commit 7bed7de); the interim numbers 2.0.1 … 2.2.2 in the commit history of 27–30 October 2026
were working labels, everything is part of the 2.0.0 line and is listed by topic below.
Verzia v kóde je **3.3.5** (zelený rámček OK; predchádzajúce vydania 3.3.4, 3.3.3, 3.3.2, 3.3.1, 3.3.0, 3.2.0, 3.1.0, 3.0.0, 2.5.0, 2.0.0); priebežné čísla 2.0.1 … 2.2.2
v histórii commitov boli pracovné označenia, všetko patrí do línie 2.0.0 a je rozdelené podľa tém.

## 3.3.5 - the green box OK / zelený rámček OK

* The right line in local_requirements.txt has a clear green box. / Správny riadok má výrazný zelený rámček.

## 3.3.4 - the line for local_requirements.txt / riadok pre local_requirements.txt

* Under the version an administrator sees the exact line for local_requirements.txt (made from what is installed) and whether the file has it. / Pod verziou je presný riadok a kontrola, či v súbore je.
* NetBox 4.7.7 skips the validators of relation fields in the REST API: the conditions of the field rules are enforced again. / NetBox 4.7.7: podmienky väzobných polí sa cez REST API znova vynútia.

## 3.3.3 - fixes / opravy

* The address for the links in the e-mails: the page shows whether it is set and offers the current one. / Pole s adresou ukazuje, či je nastavená, a ponúkne aktuálnu.
* Wrong personal numbers from one computer are counted by the hour. / Zlé osobné čísla z jedného počítača sa počítajú po hodinách.
* An e-mail rule with a summary, switched on again, starts from that moment. / Znovu zapnuté pravidlo so súhrnom neposiela staré zmeny.
* A line break in the name of an object does not stop the e-mail. / Zalomenie riadka v názve nezabráni e-mailu.
* After the wait the sign-in form is unlocked, not sent again. / Po čakaní sa formulár len odomkne.

## 3.3.2 - security fixes / bezpečnostné opravy

* Secrets in the e-mails and the audit log: more names (heslo, pwd, psk, community, credential ...), the label of the field and structured values too. / Tajné hodnoty: viac názvov, aj označenie poľa a štruktúrované údaje.
* Sign-in with a personal number: a wrong PIN with several different numbers makes the computer wait; an unknown number, a disabled and an ended access look the same with a wrong PIN; the wait and the block are checked again under the lock. / Prihlásenie číslom: skúšanie viacerých čísel spomalí počítač, neznáme a zakázané číslo vyzerajú rovnako, súbežné pokusy neprekročia limit.
* A fixed address of NetBox for the links in the e-mails (a keeper sets it on the page People with a PIN only; empty = as before), migration 0050. / Pevná adresa NetBoxu pre odkazy v e-mailoch.

## 3.3.1 - fixes / opravy

* The bell notification of an access request is removed for everybody once the request is approved, denied or cancelled. / Notifikácia žiadosti sa po rozhodnutí odstráni.
* The page of a group no longer takes the records nor the conditions of the records; unused templates removed. / Stránka skupiny už neprijme záznamy ani podmienky.

## 3.3.0 - a simpler group / jednoduchšia skupina

* A group with read (or read and write) access sees every record of its type; "Deny" and "Records the group sees" (conditions, denied records) are gone from the page; migration 0049 switches the existing groups to all records and drops their conditions and denials. / Skupina s prístupom vidí všetky záznamy; Zákaz a Záznamy zmizli.
* A member of a group sees in the menu only what the groups give him, also with A. / Člen skupiny vidí v menu len svoje, aj pri A.

## 3.2.0 - e-mails about the changes of a group / e-maily o zmenách skupiny

* A card on the page of a group: extra e-mail addresses (verified allowed domains only) told right after a member creates / changes / deletes an object of the type; several rules, audited; the other e-mails and their scheduling are untouched; migrations 0047, 0048; each rule is sent at once or as a summary every N minutes. / Karta na stránke skupiny: ďalšie e-mailové adresy, voľby vytvorenie / zmena / zmazanie, viac pravidiel; ostatné e-maily sa nemenia.

## 3.1.0 - conditions of fields, working time / podmienky polí, pracovný čas

* E-mail and audit log of changes: subject `X001 : created Tenant – name` (change of parameters / deleted), body `USER PIN : X001` and a line per filled or changed field, related objects by name, secrets hidden; the scheduling of the e-mails is unchanged. / E-mail a audit zmien: predmet `X001 : vytvorený Tenant – názov`, riadok na každé pole, súvisiace objekty menom.
* Conditions editor: "Add" with "is one of" adds all the chosen values (it took every second one). / Editor podmienok: Pridať pridá všetky označené hodnoty.
* Working-time badge is readable. / Štítok pracovného času je čitateľný.
* Working time of a PIN-only person: changed days / hours with "the general rules" chosen are refused with a message (they used to be dropped silently); each person shows how the time is set (individually / off / the general time); back to the general rules the person takes the general time. / Pracovný čas osoby len s PIN-om: zmenené hodiny pri všeobecných pravidlách sa odmietnu s hláškou; pri osobe je napísané, aký čas má; návrat na všeobecné pravidlá vezme všeobecný čas.
* Conditions of a field rule: the drop-down of a select / multiselect custom field and of a field with a fixed list (the status ...) offers only the allowed values (it offered all of them and refused the others only on saving); a value outside the rule is refused through the REST API for the model fields too. / Podmienky pravidla poľa: rozbaľovací zoznam výberového vlastného poľa a poľa s pevným zoznamom ponúka len povolené hodnoty; hodnota mimo pravidla sa odmietne aj cez REST API pri poliach modelu.

## 3.0.0 - security fixes after the audit / bezpečnostné opravy po audite

* F-01: an `Authorization` header never switches the PIN protection off for a signed-in session (REST and GraphQL). /
  Hlavička `Authorization` nikdy nevypne PIN ochranu pre prihlásenú reláciu.
* `tokens` and `api` are two flags (token, session; REST, GraphQL); `api=0` also refuses the REST API by a session (except
  the `?brief` drop-downs); everybody manages only their own API keys, foreign keys are the keepers'. / `tokens` a `api`
  sú samostatné; `api=0` blokuje aj reláciu; každý spravuje len vlastné kľúče.
* Default deny for the account and the users app (an unlisted path is refused); twins of the allowed features listed. /
  Default deny pre účet a users app.
* Fail closed: an unreadable protection state gives HTTP 503, never "no areas". Shared version in the cache NetBox shares:
  a change is seen by other processes within 0.5 s; the end of an exception is exact. / Pri nečitateľnom stave HTTP 503;
  zdieľaná verzia v cache.
* API tokens stay outside the PIN protection (decision A) - see the guide, chapter "Protection and exceptions". /
  API tokeny ostávajú mimo PIN ochrany (rozhodnutie A).

## 2.5.0 – changes since 2.0.0 (exceptions, e-mails and audit, personal number) / zmeny od 2.0.0

* An exception is no longer "all or nothing": a keeper ticks what the user may use. The password is allowed by
  default; profile, preferences, bookmarks, notifications, subscriptions, API tokens and the API (REST, GraphQL) with a
  token must be allowed one by one. / Výnimka už nie je „všetko alebo nič“: strážca zaškrtáva, čo smie používateľ
  používať. Heslo je povolené predvolene, ostatné (profil, predvoľby, záložky, notifikácie, odbery, API tokeny a API
  s tokenom) sa povoľujú po jednom.
* What is not allowed disappears from the menu and the tabs and the direct address answers 403; a token without the
  allowed API is refused. A keeper is never limited. / Čo nie je povolené, zmizne z menu a kariet a priama adresa
  vráti 403; token bez povoleného API je odmietnutý. Strážca nie je nikdy obmedzený.
* A "Change the password" link in the user menu (NetBox has none); the bell is hidden when notifications are not
  allowed. / Odkaz „Zmeniť heslo“ v menu (NetBox ho nemá); zvonček sa skryje, ak nie sú povolené notifikácie.
* An arrow under the name of every user unfolds the check boxes; green ✓ / red ✗ tags show what is allowed. A user
  who has an exception is not offered again. / Šípka pod menom používateľa rozbalí zaškrtávacie polia; zelené ✓ /
  červené ✗ štítky ukazujú, čo je povolené. Používateľ s výnimkou sa neponúka znova.
* New field `PolicyException.allowed` (migration `0042`). Existing exceptions get only the password. / Nové pole
  `PolicyException.allowed` (migrácia `0042`); existujúce výnimky dostanú len heslo.

* PIN-only people sign in with the **personal number + PIN**: the number is required, unique and unchangeable; the person is
  called `UserPIN : number` everywhere; the PIN need not be unique; global rules (number a must, shortest PIN, letter,
  digit) with an e-mail and a forced PIN change (migration `0046`). / Osoby len s PIN-om sa prihlasujú **osobným číslom
  a PIN-om**: číslo je povinné, jedinečné a nemenné; osoba sa volá `UserPIN : číslo` všade; PIN nemusí byť jedinečný;
  globálne pravidlá (povinné číslo, najkratší PIN, písmeno, číslica) s e-mailom a vynútenou zmenou PINu.
* The audit log records the changes of objects also by PIN-only people, with an expandable detail of the changed fields.
  / Audit zapisuje zmeny objektov aj osôb len s PIN-om, s rozbaliteľným detailom zmenených polí.
* A PIN-only person sees only the areas of their groups (always B). / Osoba len s PIN-om vidí len oblasti svojich skupín.

## Keys and security / Kľúče a bezpečnosť

* Key rotation covers 2FA, backup codes, the SMTP password and the PIN-only index; `userpin_check` verifies every
  encrypted value. / Rotácia kľúča pokrýva 2FA, záložné kódy, SMTP heslo aj index PIN-only; `userpin_check` overí
  každú šifrovanú hodnotu.
* Remove the PIN of a user without 2FA; `userpin_area_owners` checks eligibility. / Odstránenie PINu používateľa bez
  2FA; `userpin_area_owners` kontroluje oprávnenosť.
* The master manages the PINs while there is no CORE deputy, even with keepers. / Master spravuje PINy, kým nie je
  zástupca CORE, aj pri existujúcich strážcoch.

## The model of protection / Model ochrany

* The PIN rules only the PIN-only accesses and the users in a group or section managers; everybody else works by
  NetBox permissions. / PIN riadi iba prístupy len cez PIN a používateľov v skupine alebo správcov; ostatní podľa
  oprávnení NetBoxu.
* PIN-only accesses are no NetBox users (hidden from lists), have no requests; without a group only the PIN. /
  Prístupy len cez PIN nie sú používatelia NetBoxu (skryté), nemajú žiadosti; bez skupiny len PIN.
* Protection ON rules everybody but keepers and exceptions; OFF leaves NetBox alone and pauses the PIN-only accesses;
  the ON/OFF switch is in the interface (keepers only). / Ochrana ZAP riadi všetkých okrem strážcov a výnimiek; VYP
  necháva NetBox a pozastaví prístupy len cez PIN; prepínač je v rozhraní (len strážcovia).
* Keepers: the last-keeper rule, emergency commands `userpin_keeper`, `userpin_default_deny`. / Strážcovia: pravidlo
  posledného strážcu, núdzové príkazy.

## Section managers and requests / Správcovia úsekov a žiadosti

* A section manager with full power over his section (keepers above), PIN-only accesses under a manager, requests to
  the manager and the keepers, e-mails about the decisions. / Správca úseku s plnou mocou nad úsekom (strážcovia
  nad ním), prístupy len cez PIN pod správcom, žiadosti správcovi aj strážcom, e-maily o rozhodnutiach.

## PIN-only accesses / Prístupy len cez PIN

* E-mails both ways: the person about changes of an administrator; the administrators a summary every N minutes or at
  every change (never both); subject `PinUserNNNN made a change`, body: time, object, changed fields; sent through
  `netbox-rq` after the save. / E-maily oboma smermi: osoba o zmenách správcu; správcovia zhrnutie každých N minút
  alebo pri každej zmene (nikdy oboje); odosiela sa po uložení cez `netbox-rq`.
* Form drop-downs work; own table columns are saved. / Rozbaľovacie zoznamy vo formulároch fungujú; ukladanie vlastných
  stĺpcov.
* Conditions on relation fields: contains / starts with / is one of. / Podmienky pre polia typu relácia: obsahuje /
  začína na / je jedno z.

## Working time / Pracovný čas

* General and own rules, a country with public holidays (`holidays`), working days and hours, always shown. /
  Všeobecné a vlastné pravidlá, krajina so štátnymi sviatkami, pracovné dni a hodiny, vždy zobrazené.
* Read-only outside the time; after the end 30 minutes and one save; the country in the language of the person. /
  Mimo času len čítanie; po konci 30 minút a jedno uloženie; krajina v jazyku osoby.

## Tools / Nástroje

* `tools/pin_check.sh` – checks from outside and on the server; dependency `holidays`. / Kontrola zvonku aj na
  serveri; závislosť `holidays`.
* Slovak translations, README with the 2.x model. / Slovenské preklady, README s modelom 2.x.
