// Local synthetic fixtures only. No wallet, real RPC, release build or web server.
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { strict as assert } from 'node:assert';
import { createServer } from 'vite';
import { chromium } from '@playwright/test';

const out = fileURLToPath(new URL('../report-previews/', import.meta.url));
const vite = await createServer({ server:{middlewareMode:true,hmr:false},appType:'custom',envFile:false });
const check = process.argv.includes('--check');
let browser;
try {
  const {sampleReports} = await vite.ssrLoadModule('/tests/htmlReportFixtures.ts');
  const {renderHtmlReport} = await vite.ssrLoadModule('/src/core/report.ts');
  const samples = await sampleReports();
  if (check) browser = await chromium.launch({headless:true});
  for (const locale of ['pt-BR','en','es']) {
    const folder = join(out,locale);
    await mkdir(folder,{recursive:true});
    for (const {name,report} of samples) {
      const html = renderHtmlReport(report,locale);
      const path = join(folder,name+'.html');
      await writeFile(path,html);
      await writeFile(join(folder,name+'.json'),JSON.stringify(report,null,2));
      if (!browser) continue;
      const page = await browser.newPage({offline:true,javaScriptEnabled:false,viewport:{width:1180,height:920}});
      const requests = [], errors = [];
      page.on('request',r=>{if (!r.url().startsWith('file:')) requests.push(r.url());});
      page.on('console',msg=>{if(msg.type()==='error') errors.push(msg.text())});
      await page.goto(pathToFileURL(path).href);
      assert.equal(await page.locator('html').getAttribute('lang'),locale);
      assert.equal(await page.locator('details[open]').count(),0);
      for (const mode of ['light','dark']) {
        if (mode==='dark') await page.locator('input').check();
        assert.equal(await page.locator('main').evaluate(el=>getComputedStyle(el).backgroundColor),
          mode==='light'?'rgb(250, 247, 242)':'rgb(29, 26, 24)');
        for (const width of [1180,760,390,320]) {
          await page.setViewportSize({width,height:920});
          if (locale==='pt-BR' && (width===1180 || width===390))
            await page.screenshot({path:join(folder, name+'-'+mode+'-'+width+'.png'),fullPage:true});
          for (const summary of await page.locator('summary').all()) await summary.click();
          assert.equal(await page.locator('details[open]').count(),3);
          assert.ok((await page.locator('main').innerText()).includes(report.payloadHash));
          const overflow = await page.evaluate(()=>[...document.querySelectorAll('main,.panel,dd,.fold,.limits,.items,.meta,table')].filter(el=>el.scrollWidth>el.clientWidth+1).map(el=>[el.tagName,el.className,el.scrollWidth,el.clientWidth]));
          assert.deepEqual(overflow,[],path+' '+width+' '+JSON.stringify(overflow.slice(0,3)));
          for (const summary of await page.locator('summary').all()) await summary.click();
        }
      }
      await page.setViewportSize({width:900,height:1100});
      await page.emulateMedia({media:'print'});
      assert.equal(await page.locator('.toggle').isVisible(),false);
      assert.ok(await page.getByText(report.payloadHash,{exact:true}).isVisible(),'closed print content');
      const pdf = await page.pdf({format:'A4',printBackground:true,preferCSSPageSize:true});
      assert.ok(pdf.length>10000);
      if (locale==='pt-BR') await writeFile(join(folder,name+'.pdf'),pdf);
      assert.deepEqual(requests,[]); assert.deepEqual(errors,[]);
      await page.close();
      console.log(locale, name, report.verdict, 'OK');
    }
  }
  const {icons} = await vite.ssrLoadModule('/src/core/htmlReport/art.ts');
  const labels = {
    aave:'Aave · Permissão de 1 USDC', lido:'Lido · Staking de ETH',
    uniswap:'Uniswap · ETH → USDC', unlimited:'Aprovação ilimitada',
    'permit2-batch':'Permit2 · Vários tokens', malicious:'Indicador malicioso', unknown:'Contrato desconhecido',
  };
  const rows = Object.entries(labels).map(([name,label])=>`<article>
    <strong>${label}</strong><nav aria-label="${label}">
      <a href="pt-BR/${name}.html">PT-BR</a><a href="en/${name}.html">EN</a><a href="es/${name}.html">ES</a>
      <a href="pt-BR/${name}.json">JSON</a>${check?`<a href="pt-BR/${name}.pdf">PDF</a>`:''}
    </nav></article>`);
  await writeFile(join(out,'index.html'),`<!doctype html><html lang="pt-BR"><head>
    <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
    <title>Approval Lens · Prévias de relatórios</title><style>
    :root{--ink:#25221d;--bronze:#b46844;--accent:#854c32;--paper:#faf7f2;--base:#eee9df;--sub:#615b52;--edge:#25221d28}
    @media(prefers-color-scheme:dark){:root{--ink:#f3ece2;--bronze:#dda688;--accent:#e2aa84;--paper:#1d1a18;--base:#141210;--sub:#cec2b6;--edge:#f3ecdf32}}
    *{box-sizing:border-box}body{margin:0;color:var(--ink);background:var(--base);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
    main{max-width:830px;margin:4vh auto;background:var(--paper);padding:clamp(22px,5vw,56px);border-radius:18px;border:1px solid var(--edge)}
    .logo{width:196px;height:auto}h1{letter-spacing:-.045em;line-height:1.1;font-size:clamp(28px,5vw,39px);margin:30px 0 10px}
    p{color:var(--sub);max-width:64ch;margin:0 0 28px}article,nav{display:flex;align-items:center;flex-wrap:wrap}
    article{justify-content:space-between;gap:6px;border-top:1px solid var(--edge);padding:16px 0}
    nav{gap:16px}a{font-weight:600;color:var(--accent);font-size:14px;text-underline-offset:4px}
    footer{border-top:1px solid var(--edge);padding-top:16px;color:var(--sub);font-size:13px}
    @media(max-width:680px){main{margin:0;border:0;border-radius:0}article{align-items:flex-start;flex-direction:column}}
    </style></head><body><main>${icons.logo}<h1>Prévias dos relatórios</h1>
    <p>Sete cenários de teste com dados sintéticos e respostas RPC simuladas. Nenhuma carteira real foi usada. O exemplo malicioso usa um endereço de teste.</p>
    ${rows.join('')}<footer>Escolha o idioma para abrir o HTML. Use o controle no cabeçalho para alternar entre os temas. Os arquivos JSON correspondem aos mesmos dados sanitizados.</footer>
    </main></body></html>`);
  console.log(out);
} finally {await browser?.close(); await vite.close();}
