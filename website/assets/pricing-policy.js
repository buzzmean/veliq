(function(){'use strict';window.veliqPricing={"version":"20261130-beta1","currency":"RUB","period_days":30,"prices":{"player":399,"club":299},"terms":[{"months":1,"discount":0},{"months":3,"discount":5},{"months":6,"discount":10},{"months":12,"discount":20}],"reminder_days":7,"club_terms":[{"months":1,"discount":0},{"months":3,"discount":0},{"months":6,"discount":0},{"months":12,"discount":0}],"open_beta":{"enabled":true,"discount":50}};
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

})();
