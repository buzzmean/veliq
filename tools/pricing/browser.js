window.veliqPrice=function(kind,months,seats,baseRub){
  var p=window.veliqPricing,terms=kind==='club'?p.club_terms:p.terms;
  var term=terms.find(function(t){return t.months===months;});
  var rub=baseRub===undefined?p.prices[kind]:baseRub;
  if(!term||!Number.isSafeInteger(seats)||seats<1||!Number.isSafeInteger(rub)||rub<1)throw new Error('PRICE_INVALID');
  var base=rub*100*months*seats;
  if(!Number.isSafeInteger(base))throw new Error('PRICE_INVALID');
  var discount=Math.max(term.discount,p.open_beta.enabled?p.open_beta.discount:0);
  return {base:base,amount:Math.floor((base*(100-discount)+50)/100),discount:discount};
};
if(typeof document!=='undefined') {
  // Keep generated calculator defaults consistent with this policy asset.
  document.querySelectorAll('[data-beta-cost]').forEach(function(input){input.value=window.veliqPrice('club',1,1).amount/100;});
}
