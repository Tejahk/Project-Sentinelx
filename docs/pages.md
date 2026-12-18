# Sentinel X · Browser demo

**GitHub Pages target after publication** · `https://tejahk.github.io/Project-Sentinelx/`

[Desktop capture](portfolio/pages-desktop.png) · [Mobile capture](portfolio/pages-mobile.png) · [Sample report](reports/investigation.pdf) · [Full local application demo](demo.md)

This separate walkthrough runs in the browser. No login, provider keys, backend or installation are needed for visitors to the published page. The production app and its data are separate.

## Try it in 30 seconds

1. Select an event in **ThreatGraph**. Compare its evidence with the account or endpoint node. Select **Open investigation**.
2. Choose **SOAR playbook → Dry run**. Review the proposed local changes and approve or cancel. After approval, use **Review case** to mark it Resolved, add a synthetic note and save.
3. Return to **Command center** to see the counts change. Use **Reset Demo** to restore the original seven cases and 24 events.

For a longer review, run **Password spraying** in the simulation lab. Three accounts share a single source. In **Rule preview**, choose Failed sign-in, threshold 3 and 60 seconds. Compare grouping by account with grouping by IP. The preview counts qualifying windows within each run, across the whole demo. Expand a match to see the records behind it. The MITRE view groups cases by technique.

## Boundaries

- All cases and timestamps are synthetic. Each scenario adds a predefined training case and its evidence. The browser exercises a small threshold evaluator. The [Flask demo](demo.md) runs the full detection engine and authorization checks.
- AI guidance is pre-generated example text. Approval changes only browser memory. This illustrates the workflow without server-side enforcement or endpoint actions.
- The PDF is a fixed export of a different synthetic investigation. It does not contain visitor input. Resetting or reloading clears the current session. The demo caps the queue at 40 cases. Use only fictional details.
- Only the four files in the deployment allowlist are published. All assets use relative URLs. The page has no analytics, local storage, service worker or API client. Its content security policy blocks network connections from scripts and form submissions. Like any static host, GitHub Pages receives requests for the files themselves.

## Local preview and verification

From the repository root, serve only the demo directory.

```bash
python3 -m http.server 8592 --bind 127.0.0.1 --directory pages
```

Open **http://127.0.0.1:8592/**. Stop the server with Ctrl+C. For regression testing with Playwright Python and Chromium installed, run `python tools/check_pages.py`. The test stages only the public files on a loopback server under the project path. It checks the UI at four widths, checks the download against the reviewed PDF and rejects unexpected browser requests.

## Publish only after approval

1. Merge the reviewed branch into `main` after authorization. In repository **Settings → Pages → Build and deployment**, set **Source** to **GitHub Actions**. Leave the default domain for the URL above.
2. In **Actions → Publish Sentinel X demo**, choose **Run workflow**, select **main** and run it only with publication approval. The [workflow](../.github/workflows/pages-demo.yml) has no push or pull-request trigger. It packages only `index.html`, `demo.css`, `demo.js` and `sample.pdf` from `pages/`. Only the publish job receives Pages and OIDC write permissions.
3. Confirm the URL in the deployment output, then test in a signed-out browser. Check graph selection, a simulation, reset and the PDF. Verify there are no requests to application servers. Share the public link only after these checks.
4. To roll back, restore the last reviewed static files through a PR and manually republish from main after approval. To take the site offline, use the repository's Pages unpublish control.
