# Class 13 — NotesApp Login Rate Limiting

**Katie**

## Rate limit — NotesApp flaw #5 closed

| Lab step | Result |
| --- | --- |
| Attack 1 — Password guessing before the fix | The admin password was found on try **147**, after **7.6 seconds**. The first 146 responses were `200`. The successful attempt returned `302`. |
| Attack 2 — One password across accounts | **4 accounts** opened in the lab worksheet checkpoint. My local run stopped with an input encoding error before sending login requests. |
| Fix 1 — Counter per account | The successful rerun returned `200` **5 times** and `429` **195 times**. |
| Fix 2 — Counter per IP address | The worksheet expects `FOUND: 0 accounts`. In my simulated check, attempt **20** reached the login check and attempt **21** returned `429` before the database query, even with a different username. |
| Proof — Normal Alice login | A login on the running app returned `302`. |
| Proof — Correct password after the account limit | The simulated correct-password check returned `429`. The running app log also recorded `login blocked username='alice'`. |

## Changes in `web/app.py`

The login route tracks failed attempts in a 60-second window. It returns `429` before checking the password if the account has already recorded five failures or the IP address has already recorded twenty. The IP limit is higher because several users can share one address.

## The price

Eve can still temporarily lock Alice out by triggering the account limit, so Alice may receive `429` even with the correct password.

## Screenshots

### Baseline results

**Baseline password guessing.** 147 attempts in 7.6 seconds.

![Baseline password guessing](screenshots/01-baseline-results.png)
**Baseline application log.** 146 failed attempts and one successful admin login.

![Baseline application log](screenshots/02-baseline-log.png)

### Rate-limit tests

**Account limit after the fix.** Five HTTP 200 responses and 195 HTTP 429 responses.

![Account limit after the fix](screenshots/03-account-limit.png)
**Both limits.** The simulated account and IP checks both returned HTTP 429.

![Both limits](screenshots/04-account-and-ip-checks.png)
**IP limit at the boundary.** In the simulated test, attempt 20 reached login handling and attempt 21 returned HTTP 429.

![IP limit at the boundary](screenshots/05-ip-limit-boundary.png)
**Alice blocked in the running app.** The running app logged three blocked requests for Alice.

![Alice blocked in the running app](screenshots/06-alice-blocked-log.png)

<details>
<summary>Setup and troubleshooting</summary>

**Lab files downloaded.** PowerShell output from the lab setup.

![Lab files downloaded](screenshots/07-lab-setup.png)
**Earlier failed run.** An earlier run returned HTTP 500 for 200 requests.

![Earlier failed run](screenshots/08-earlier-http-500-run.png)

</details>



