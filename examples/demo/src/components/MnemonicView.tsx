import { useState } from 'react';

export function MnemonicView({
  mnemonic,
  onContinue,
}: {
  mnemonic: string[];
  onContinue: () => void;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    await navigator.clipboard.writeText(mnemonic.join(' '));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <>
      <p>
        This is the only way to recover your account if you lose this device. It will not be shown
        again.
      </p>
      <pre>{mnemonic.join(' ')}</pre>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginBottom: '1rem' }}>
        <button type="button" className="copy-btn" onClick={handleCopy}>
          {copied ? '✓ copied' : 'copy'}
        </button>
        <button type="button" className="primary" onClick={onContinue}>
          continue to sign in
        </button>
      </div>
    </>
  );
}
