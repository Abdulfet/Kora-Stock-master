/* Compatibility route for the previous standalone auth bookmark.
 * Never transfer old OAuth codes, raw session tokens or arbitrary redirects.
 * All authentication lives in the canonical integrated application. */
(function(){
  'use strict';
  const source=new URL(location.href);
  const target=new URL('./index.html',source);
  const invite=source.searchParams.get('invite');
  if(invite&&(/^\d{6}$/.test(invite)||/^[A-Za-z0-9_-]{24,180}$/.test(invite))) {
    target.searchParams.set('invite',invite);
  }
  location.replace(target.href);
})();
