import { useState } from 'react';
import { AuthForm } from '../components/AuthForm';
import { Header } from '../components/Header';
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
  const [authView, setAuthView] = useState<AuthView>('signup');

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
