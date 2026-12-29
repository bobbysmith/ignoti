import { Nymity } from '@nymity/sdk';

export const nymity = new Nymity({
  backendUrl: import.meta.env.VITE_BACKEND_URL ?? 'http://localhost:8787',
});
nymity.init();
