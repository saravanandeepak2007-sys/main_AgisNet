export function backendOrigin(env) {
  const backend = env.AGISNET_BACKEND_URL;
  const pin = env.AGISNET_STAGING_BACKEND_ORIGIN;
  if (env.AGISNET_ENV?.trim().toLowerCase() === 'staging' || pin) {
    const target = URL.canParse(backend) ? new URL(backend) : null;
    if (env.AGISNET_ENV !== 'staging' || !target || target.protocol !== 'https:'
        || target.port || target.origin !== backend || target.hostname.endsWith('.')
        || target.hostname === 'main-agisnet.onrender.com' || backend !== pin) {
      throw new Error('Staging requires a verified HTTPS backend origin');
    }
  }
  return backend;
}
