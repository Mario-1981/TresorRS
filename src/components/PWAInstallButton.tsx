import React, { useState } from 'react';
import { Download, Share, Smartphone, X } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';

interface PWAInstallButtonProps {
  variant?: 'sidebar' | 'compact';
  onAction?: () => void;
}

export function PWAInstallButton({ variant = 'sidebar', onAction }: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, platform, isAppleMobile, isAndroid, install } = usePWAInstall();
  const [guideOpen, setGuideOpen] = useState(false);

  // Never show install controls if already running as an installed WebApp
  if (isInstalled) {
    return null;
  }

  // Show button when native install prompt is available OR on iPhone/iPad/Android
  const canShow = isInstallable || isAppleMobile || isAndroid;
  if (!canShow) {
    return null;
  }

  const handleClick = async () => {
    if (isInstallable) {
      await install();
      onAction?.();
      return;
    }
    setGuideOpen(true);
  };

  const buttonLabel = isAppleMobile ? 'Auf Home-Bildschirm' : 'App installieren';

  const buttonClass =
    variant === 'compact'
      ? 'inline-flex items-center justify-center gap-1.5 px-3 py-2 min-h-[40px] sm:min-h-0 sm:py-1.5 text-xs font-medium text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-800 bg-blue-50/70 dark:bg-blue-950/30 hover:bg-blue-100/70 dark:hover:bg-blue-950/60 rounded-md transition-colors whitespace-nowrap shrink-0'
      : 'w-full inline-flex items-center justify-center gap-1.5 px-2.5 py-2 min-h-[44px] lg:min-h-0 lg:py-1.5 text-xs font-medium text-blue-800 dark:text-blue-300 bg-blue-50/70 dark:bg-blue-950/40 border border-blue-200 dark:border-blue-900 rounded-md hover:bg-blue-100/70 dark:hover:bg-blue-950/70 transition-colors whitespace-nowrap';

  return (
    <>
      <button type="button" onClick={() => void handleClick()} className={buttonClass}>
        {isAppleMobile ? (
          <Smartphone className="w-3.5 h-3.5 shrink-0" />
        ) : (
          <Download className="w-3.5 h-3.5 shrink-0" />
        )}
        <span>{buttonLabel}</span>
      </button>

      {guideOpen && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/50 flex items-end sm:items-center justify-center p-0 sm:p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="pwa-install-title"
          onClick={() => setGuideOpen(false)}
        >
          <div
            className="w-full sm:max-w-md bg-white dark:bg-slate-900 border-t sm:border border-slate-200 dark:border-slate-800 rounded-t-xl sm:rounded-lg overflow-hidden pb-safe"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2 min-w-0">
                <Smartphone className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                <h3
                  id="pwa-install-title"
                  className="font-display text-base font-semibold text-slate-900 dark:text-white truncate"
                >
                  {platform === 'ipad'
                    ? 'TresorRS auf dem iPad installieren'
                    : platform === 'iphone'
                      ? 'TresorRS auf dem iPhone installieren'
                      : 'TresorRS auf Android installieren'}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setGuideOpen(false)}
                className="p-2 -mr-1 text-slate-500 hover:text-slate-900 dark:hover:text-white rounded-md min-w-[44px] min-h-[44px] flex items-center justify-center"
                aria-label="Anleitung schließen"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
              {isAppleMobile ? (
                <>
                  <p>
                    Öffnen Sie TresorRS in <strong className="text-slate-900 dark:text-white">Safari</strong>, um die
                    Anwendung als vollwertige Web-App ohne Browserleiste direkt vom Home-Bildschirm zu starten:
                  </p>
                  <ol className="space-y-2.5 list-decimal list-inside">
                    <li>
                      Tippen Sie {platform === 'ipad' ? 'oben rechts' : 'unten in der Safari-Leiste'} auf das{' '}
                      <span className="inline-flex items-center gap-1 font-medium text-slate-900 dark:text-white">
                        <Share className="w-3.5 h-3.5 text-blue-700 dark:text-blue-400 inline" />
                        Teilen-Symbol
                      </span>
                      .
                    </li>
                    <li>
                      Wählen Sie im Menü{' '}
                      <strong className="text-slate-900 dark:text-white">Zum Home-Bildschirm</strong>.
                    </li>
                    <li>
                      Bestätigen Sie oben rechts mit{' '}
                      <strong className="text-slate-900 dark:text-white">Hinzufügen</strong>.
                    </li>
                  </ol>
                </>
              ) : (
                <>
                  <p>
                    Fügen Sie TresorRS als Web-App auf Ihrem Android-Gerät hinzu, um direkten Zugriff vom
                    Startbildschirm zu erhalten:
                  </p>
                  <ol className="space-y-2.5 list-decimal list-inside">
                    <li>
                      Öffnen Sie das Browser-Menü (<strong className="text-slate-900 dark:text-white">⋮</strong> oben
                      rechts in Chrome, Edge oder Firefox).
                    </li>
                    <li>
                      Tippen Sie auf{' '}
                      <strong className="text-slate-900 dark:text-white">App installieren</strong> oder{' '}
                      <strong className="text-slate-900 dark:text-white">Zum Startbildschirm hinzufügen</strong>.
                    </li>
                    <li>
                      Bestätigen Sie die Installation mit{' '}
                      <strong className="text-slate-900 dark:text-white">Installieren</strong>.
                    </li>
                  </ol>
                </>
              )}

              <div className="pt-2">
                <button
                  type="button"
                  onClick={() => setGuideOpen(false)}
                  className="w-full py-2.5 min-h-[44px] text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors"
                >
                  Verstanden
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
