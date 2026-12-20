"""End-to-end test: real passkeys (Chrome virtual authenticator) against the Node server."""
import asyncio, json, os, sys
from playwright.async_api import async_playwright

BASE = sys.argv[1] if len(sys.argv) > 1 else 'http://localhost:8790'
G = '4dkey-v1|RXW+,P1.1,P5.0,RYW-,P7.3,RXY+'
WEAK = '4dkey-v1|P1.1,P2.2'
results = []

def check(name, cond, info=''):
    results.append((name, bool(cond)))
    print(('PASS ' if cond else 'FAIL ') + name + (f'  [{info}]' if info else ''))

async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path=os.environ.get('CHROME_PATH') or None, args=['--no-sandbox'])
        page = await b.new_page(viewport={'width': 480, 'height': 900})
        errs = []
        page.on('pageerror', lambda e: errs.append(str(e)))
        cdp = await page.context.new_cdp_session(page)
        await cdp.send('WebAuthn.enable')
        opts = {'options': {
            'protocol': 'ctap2', 'transport': 'internal', 'hasResidentKey': True,
            'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True}}
        auth1 = await cdp.send('WebAuthn.addVirtualAuthenticator', {'options': {
            'protocol': 'ctap2', 'transport': 'internal', 'hasResidentKey': True,
            'hasUserVerification': True, 'isUserVerified': True, 'automaticPresenceSimulation': True}})
        await page.goto(BASE + '/')
        await page.wait_for_function('window.ready === true')

        async def ev(js):
            return await page.evaluate(f"""async () => {{ try {{ return {{ ok: true, v: await ({js}) }}; }} catch (e) {{ return {{ ok: false, code: e.code, data: e.data, msg: String(e) }}; }} }}""")

        r = await ev(f"c1.register('{WEAK}')")
        check('weak 4D key rejected at registration', not r['ok'] and r['code'] == 'weak_gesture', r.get('code'))
        r = await ev(f"c1.register('{G}')")
        check('register passkey + 4D key', r['ok'] and r['v']['ok'], r.get('msg', ''))

        ch = await ev("c1.requestPayment({ payee: 'Rahul Sharma', amount: 500000 })")
        check('payment challenge issued', ch['ok'] and len(ch['v']['poseSeed']) == 64)
        r = await ev(f"c1.approvePayment({json.dumps(ch['v'])}, '4dkey-v1|RXW+,P1.1,P5.0,RYW-,P7.3,RXY-')")
        check('wrong 4D key rejected (after valid signature)', not r['ok'] and r['code'] == 'wrong_gesture' and r['data'].get('remaining') == 4, r.get('code'))

        # capture the approve body for the replay test
        await page.evaluate("""() => { const f = window.fetch; window.fetch = async (u, o) => { if (String(u).endsWith('pay-approve')) window.lastApprove = o.body; return f(u, o); }; }""")
        r = await ev(f"c1.approvePayment({json.dumps(ch['v'])}, '{G}')")
        check('correct 4D key + passkey approves payment', r['ok'] and r['v']['ledgerIndex'] == 1, r.get('msg', ''))

        r = await page.evaluate("""async () => (await fetch('/api/4d/pay-approve', { method: 'POST', headers: { 'content-type': 'application/json' }, body: window.lastApprove })).json()""")
        check('replaying the same approval is blocked', r.get('error') == 'tx_used', r.get('error'))

        # signature for payment A sent as approval for payment B (bigger amount)
        a = await ev("c1.requestPayment({ payee: 'Rahul Sharma', amount: 1000 })")
        bb = await ev("c1.requestPayment({ payee: 'Attacker', amount: 99999900 })")
        swapped = dict(a['v']); swapped['txId'] = bb['v']['txId']
        r = await ev(f"c1.approvePayment({json.dumps(swapped)}, '{G}')")
        check('signature for one payment cannot approve another', not r['ok'] and r['code'] == 'bad_client_data', r.get('code'))

        # expiry
        e = await ev("c1.requestPayment({ payee: 'Late', amount: 100 })")
        await page.evaluate(f"fetch('{BASE}/test/skew?ms=61000')")
        await page.wait_for_timeout(100)
        r = await ev(f"c1.approvePayment({json.dumps(e['v'])}, '{G}')")
        check('expired challenge is rejected', not r['ok'] and r['code'] == 'tx_expired', r.get('code'))

        # second payment still works and extends the ledger
        ok2 = await ev("c1.requestPayment({ payee: 'Priya', amount: 25000, currency: 'INR' })")
        r = await ev(f"c1.approvePayment({json.dumps(ok2['v'])}, '{G}')")
        check('second payment appends block 2', r['ok'] and r['v']['ledgerIndex'] == 2, r.get('msg', ''))

        # user-2 cannot use user-1's transaction
        r = await ev(f"c2.approvePayment({json.dumps(ok2['v'])}, '{G}')")
        check("another user can't approve your payment", not r['ok'], r.get('code'))

        # lockout on user-2
        await ev(f"c2.register('{G}')")
        x = await ev("c2.requestPayment({ payee: 'Someone', amount: 100 })")
        codes = []
        for _ in range(5):
            r = await ev(f"c2.approvePayment({json.dumps(x['v'])}, '4dkey-v1|RXW+,P0.0,P0.1,RXY+,RXY+,RXY+')")
            codes.append(r.get('code'))
        r = await ev(f"c2.approvePayment({json.dumps(x['v'])}, '{G}')")
        check('5 wrong 4D keys lock the account', codes[-1] == 'locked' and r.get('code') == 'locked', ','.join(map(str, codes)) + ' then ' + str(r.get('code')))

        # registering another passkey needs the existing 4D key
        # a second device: new virtual authenticator
        await cdp.send('WebAuthn.removeVirtualAuthenticator', {'authenticatorId': auth1['authenticatorId']})
        await cdp.send('WebAuthn.addVirtualAuthenticator', opts)
        r = await ev("c1.register('4dkey-v1|RXW+,P2.2,P3.3,RYW-,P0.0,RXY+')")
        check('adding a passkey needs the existing 4D key', not r['ok'] and r['code'] == 'wrong_gesture', r.get('code'))
        r = await ev(f"c1.register('{G}')")
        check('second device registers with the right 4D key', r['ok'], r.get('msg', ''))
        p3 = await ev("c1.requestPayment({ payee: 'From phone 2', amount: 700 })")
        r = await ev(f"c1.approvePayment({json.dumps(p3['v'])}, '{G}')")
        check('second device can approve', r['ok'] and r['v']['ledgerIndex'] == 3, r.get('msg', ''))

        led = await page.evaluate(f"fetch('{BASE}/test/ledger').then(r => r.json())")
        check('ledger verifies', led['ok'] and led['blocks'] == 3, json.dumps(led))
        await page.evaluate(f"fetch('{BASE}/test/tamper')")
        led = await page.evaluate(f"fetch('{BASE}/test/ledger').then(r => r.json())")
        check('editing an old receipt is caught', (not led['ok']) and led['bad'] == [1], json.dumps(led))
        appr = await page.evaluate(f"fetch('{BASE}/test/approved').then(r => r.json())")
        check('onApproved hook ran once per approval', len(appr) == 3)

        # the web component
        await page.locator('fourd-pad').scroll_into_view_if_needed()
        await page.evaluate("document.getElementById('pad').shadowRoot.querySelector('[data-k=\"2\"][data-s=\"1\"]').click()")
        await page.wait_for_timeout(300)
        box = await page.locator('fourd-pad').bounding_box()
        # tap around the canvas until two points register
        import itertools
        taps = 0
        for dx, dy in itertools.product(range(-150, 151, 25), range(-150, 151, 25)):
            n = await page.evaluate("document.getElementById('pad').length")
            if n >= 3: break
            await page.mouse.click(box['x'] + box['width'] / 2 + dx, box['y'] + box['width'] / 2 + dy)
            await page.wait_for_timeout(30)
        val = await page.evaluate("document.getElementById('pad').value")
        check('<fourd-pad> records turns and taps', val.startswith('4dkey-v1|RXW+,P'), val)
        await page.wait_for_timeout(500)
        await page.screenshot(path=os.path.join(os.path.dirname(__file__), 'pad.png'))
        check('no page errors', not errs, '; '.join(errs))
        await b.close()

asyncio.run(main())
failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
