#!/usr/bin/env python3
"""Render browser policy and static prices from the single embedded JSON policy."""
import json,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
p=json.loads((ROOT/'website/assets/pricing-policy.json').read_text())
def quote(kind,months,seats):
 term=next(t for t in p['club_terms' if kind=='club' else 'terms'] if t['months']==months)
 discount=max(term['discount'],p['open_beta']['discount'] if p['open_beta']['enabled'] else 0)
 base=p['prices'][kind]*100*months*seats
 return base,(base*(100-discount)+50)//100,discount
def rub(k):return f'{k//100:,}'.replace(',','\u00a0')+f',{k%100:02d} ₽'
js='(function(){\'use strict\';window.veliqPricing='+json.dumps(p,ensure_ascii=False,separators=(',',':'))+';\n'+(ROOT/'tools/pricing/browser.js').read_text()+'\n})();\n'
(ROOT/'website/assets/pricing-policy.js').write_text(js)
for filename in ['pricing','clubs','index','account','terms','support']:
 f=ROOT/f'website/{filename}.html';s=f.read_text()
 def render(m):
  base,amount,d=quote(m[1],int(m[2]),int(m[3]))
  return m[0][:m[0].index('>')+1]+(f'<del>{rub(base)}</del> ' if d else '')+f'<strong>{rub(amount)}</strong></span>'
 s=re.sub(r'<span data-price-kind="(player|club)" data-months="(\d+)" data-seats="(\d+)">.*?</span>',render,s)
 s=re.sub(r'(<td data-term-discount="(\d+)">).*?</td>',lambda m:m[1]+str(quote('player',int(m[2]),1)[2])+'%</td>',s)
 s=re.sub(r'(data-beta-cost value=")[^"]+',lambda m:m[1]+str(quote('club',1,1)[1]/100),s)
 s=re.sub(r'(<[^>]*data-beta-banner)(?: hidden)?(>)',lambda m:m[1]+('' if p['open_beta']['enabled'] else ' hidden')+m[2],s)
 s=re.sub(r'(pricing-policy\.js\?v=)[^"\s]+',lambda m:m[1]+p['version']+('-on' if p['open_beta']['enabled'] else '-off'),s)
 # Structured data is plain text rather than price markup.
 if filename in ['index','support']:
  parts=s.split('</script>',1)
  # JSON-LD may follow other scripts: update the exact FAQ answer only.
  def faq(m):
   data=json.loads(m[1])
   for obj in (data if isinstance(data,list) else [data]):
    for q in obj.get('mainEntity',[]):
     if q.get('name') in ['Сколько стоит и как оплатить?','Сколько стоит VELIQ?']:
      q['acceptedAnswer']['text']=f"Личный тариф — {rub(quote('player',1,1)[1])} за 30 дней; клубный — {rub(quote('club',1,1)[1])} за ПК за 30 дней. "+('Открытая бета: 50% от базовых 399/299 ₽, скидки не суммируются. ' if p['open_beta']['enabled'] else '')+'Доступность оплаты указана в личном кабинете. Автосписаний нет.'
   return '<script type="application/ld+json">'+json.dumps(data,ensure_ascii=False,separators=(',',':'))+'</script>'
  s=re.sub(r'<script type="application/ld\+json">(.*?)</script>',faq,s,flags=re.S)
 f.write_text(s)
