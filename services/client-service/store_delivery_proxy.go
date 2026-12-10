package clientservice

// Store's UI and its system-account acquisition/identity services can inherit
// WinINET proxy settings through WinHTTP automatic discovery. Our listener is
// intentionally owner-SID scoped and must reject those service identities.
// Keep this narrow Microsoft chain on the OS route instead of weakening proxy
// authorization or sending UI and acquisition requests through different exits.
// Match this exact string when recognizing our lease; arbitrary bypass edits
// remain foreign and must be preserved. Legacy empty-bypass leases still load.
const storeDeliveryProxyBypassV1 = "mp.microsoft.com;*.mp.microsoft.com;commerce.microsoft.com;*.commerce.microsoft.com;storeedge.microsoft.com;sfdataservice.microsoft.com;windowsupdate.com;*.windowsupdate.com;msftconnecttest.com;*.msftconnecttest.com;login.live.com;*.login.live.com;login.microsoftonline.com;device.login.microsoftonline.com"

const storeDeliveryProxyBypass = storeDeliveryProxyBypassV1 + ";store-images.s-microsoft.com;watson.events.data.microsoft.com"

// Anticheat system services must stay on the OS route, not gain access to the
// owner-scoped listener. Keep previous lease strings recognizable on upgrade.
const compatibilityProxyBypass = storeDeliveryProxyBypass + ";gameguard.ac;*.gameguard.ac"
