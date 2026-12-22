// Local synthetic fixtures only. No wallet, real RPC, release build or web server.
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { strict as assert } from 'node:assert';
import { createServer } from 'vite';
import { chromium } from '@playwright/test';

const round3=process.argv.includes('--round-3');
const round2=round3||process.argv.includes('--round-2');
const postQA=round2||process.argv.includes('--post-qa');
const out = fileURLToPath(new URL(round3?'../report-previews/round-3-synthetic/':round2?'../report-previews/round-2-synthetic/':postQA?'../report-previews/qa-synthetic/':'../report-previews/', import.meta.url));
const vite = await createServer({ server:{middlewareMode:true,hmr:false},appType:'custom',envFile:false });
const check = process.argv.includes('--check');
let browser;
try {
  const {sampleReports} = await vite.ssrLoadModule('/tests/htmlReportFixtures.ts');
  const {renderHtmlReport} = await vite.ssrLoadModule('/src/core/report.ts');
  const samples = await sampleReports(postQA,round2,round3);
  const {signers} = await vite.ssrLoadModule('/tests/messageFixtures.ts');
  if (check) browser = await chromium.launch({headless:true});
  await Promise.all(['pt-BR','en','es'].map(async locale => {
    const folder = join(out,locale);
    await mkdir(folder,{recursive:true});
    for (const {name,report} of samples) {
      const html = renderHtmlReport(report,locale);
      const path = join(folder,name+'.html');
      if (check) {
        for(const field of [report.origin,report.method,report.verdict,report.payloadHash,report.chainIdHex,report.decision])
          if (field) assert.ok(html.includes(field),name+' '+field);
        if (round3) assert.ok(report.networkLog.every(entry=>entry.status==='skipped'));
        const verifyAction = action => {
          for(const key of ['tokenAddress','spender','amountRaw','minOutputRaw','deadline','sigDeadline','allowanceScope','targetContract'])
            if(action[key]) assert.ok(html.includes(action[key]),name+' '+key);
          action.subActions?.forEach(verifyAction);
        };
        verifyAction(report.decoded);
        assert.ok(!html.includes('0x'+'1'.repeat(40)));
        if (['04b','cow-capped','cow-unlimited'].includes(name)) assert.equal(report.origin,'https://swap.cow.fi');
        if (name.startsWith('sign-') || name.startsWith('07')) {
          assert.ok(report.networkLog.every(entry=>entry.status==='skipped'));
          for (const signer of signers) for (const file of [JSON.stringify(report),html])
            assert.ok(!file.toLowerCase().includes(signer.slice(2).toLowerCase()),name+' leaked signer');
        }
        assert.ok(!/<script|<iframe|<img/i.test(html));
      }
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
          if ((locale==='pt-BR' && (width===1180 || width===390)) || (postQA && width===390))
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
      if (locale==='pt-BR' || round2) await writeFile(join(folder,name+'.pdf'),pdf);
      assert.deepEqual(requests,[]); assert.deepEqual(errors,[]);
      await page.close();
      console.log(locale, name, report.verdict, 'OK');
    }
  }));
  const {icons} = await vite.ssrLoadModule('/src/core/htmlReport/art.ts');
  const labels = {
    aave:'Aave · Permissão de 1 USDC', lido:'Lido · Staking de ETH',
    uniswap:'Uniswap · ETH → USDC', unlimited:'Aprovação ilimitada',
    'permit2-batch':'Permit2 · Vários tokens', malicious:'Indicador malicioso', unknown:'Contrato desconhecido',
  };
  if (round2) Object.assign(labels,{
    '04a':'CoW · Ordem em ETH com mínimo em USDC','04b':'CoW · Permissão de 0,202821 USDC',
    '05a':'V4 · ETH → USDC','05b':'V4 · USDC → ETH e duas permissões',
    '05c':'Arbitrum · V3 e UNWRAP_WETH','06a':'Arbitrum · V3, UNWRAP_WETH e SWEEP',
    '07':'Chamada desconhecida com ETH e conta mascarada',
    '07-batch':'Lote com chamada desconhecida e ETH',
    'sign-text':'personal_sign · Texto','sign-hex':'personal_sign · Texto em hexadecimal',
    'sign-typed':'EIP-712 · Mensagem genérica',
  });
  if (postQA) Object.assign(labels,{
    revoke:'Revoke · 66 → 0 USDC (pedido bloqueado)', 'eth-batch':'Ethereum · 3 chamadas',
    'arb-batch':'Arbitrum One · 2 chamadas','signature-transfer':'Permit2 · Transferência única de USDC e WETH',
    'cow-eth':'CoW · Ordem em ETH','cow-capped':'CoW · 1,2 USDC','cow-unlimited':'CoW · Permissão ilimitada',
    'v4-partial':'Uniswap V4 · 3 ações não verificadas','v4-unwrap':'Uniswap V4 · Etapa em WETH e saída declarada em ETH',
  });
  if (round3) Object.assign(labels,{
    revoke:'Revoke · Pedido de zero sem consulta RPC',
    'v4-22':'Ethereum · V4 e sufixo sintético de 22 bytes',
    'v3-22':'Arbitrum · V3 e sufixo sintético de 22 bytes',
    'relay':'Arbitrum · Aprovação e depósito sintético de 1,25 USDC na Relay',
    'relay-partial':'Arbitrum · Mesmo autorizado e dados incompletos',
  });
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
    <p>${samples.length} cenários de teste com dados sintéticos ${round3?'sem consultas externas':'e respostas RPC simuladas'}. Nenhuma carteira real foi usada. O exemplo malicioso usa um endereço de teste.</p>
    ${rows.join('')}<footer>Escolha o idioma para abrir o HTML. Use o controle no cabeçalho para alternar entre os temas. Os arquivos JSON correspondem aos mesmos dados sanitizados.</footer>
    </main></body></html>`);
  console.log(out);
} finally {await browser?.close(); await vite.close();}
