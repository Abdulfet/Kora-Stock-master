// Review release defaults: enabling these requires a reviewed staging migration and provider configuration.
(function(root){'use strict';
  Object.defineProperty(root,'KORA_MULTI_TENANT_REVIEW',{
    value:Object.freeze({enabled:false,providers:Object.freeze({google:false,phone:false,email:false})}),
    configurable:false,writable:false
  });
})(window);
