import { useState } from 'react';
import { AuthForm } from '../components/AuthForm';
import { Header } from '../components/Header';
import { SIGNED_IN_BEFORE_KEY } from '../context/session';
import type { AuthView } from '../types';

function title(view: AuthView): string {
  if (view === 'login') {
    return 'sign in';
  }
  if (view === 'recover') {
    return 'recover';
  }
  return 'sign up';
}

export function Demo() {
  const [authView, setAuthView] = useState<AuthView>(() =>
    localStorage.getItem(SIGNED_IN_BEFORE_KEY) ? 'login' : 'signup'
  );

  return (
    <>
      <Header slug="demo" />

      <main className="app-main app-main--centered">
        <section className="panel">
          <h2>{title(authView)}</h2>
          <AuthForm view={authView} onSession={() => {}} onSwitchView={setAuthView} />
        </section>
      </main>
    </>
  );
}
