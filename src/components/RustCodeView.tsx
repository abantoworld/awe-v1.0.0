import { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { downloadTextFile } from '../engine/crateExporter';

interface RustCodeViewProps {
  filename: string;
  description?: string;
  code: string;
  maxHeightClass?: string;
}

export function RustCodeView({
  filename,
  description,
  code,
  maxHeightClass = 'max-h-[560px]',
}: RustCodeViewProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  const handleDownload = () => {
    const base = filename.split('/').pop() || 'lib.rs';
    downloadTextFile(base, code, 'text/plain;charset=utf-8');
  };

  const lines = code.split('\n');

  return (
    <div className="border border-slate-200 rounded-lg overflow-hidden bg-[#0b1120]">
      <div className="flex items-center justify-between gap-4 px-4 py-2.5 bg-slate-900 border-b border-slate-800">
        <div className="min-w-0">
          <div className="font-mono text-xs font-medium text-slate-100 truncate">{filename}</div>
          {description && (
            <div className="text-[11px] text-slate-400 truncate mt-0.5">{description}</div>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-950 bg-slate-100 hover:bg-white rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download</span>
          </button>
        </div>
      </div>

      <div className={`overflow-auto clean-scroll-dark ${maxHeightClass}`}>
        <table className="w-full border-collapse font-mono text-[12px] leading-[1.6] text-slate-200">
          <tbody>
            {lines.map((line, i) => (
              <tr key={i} className="hover:bg-slate-800/40">
                <td className="select-none text-right pr-4 pl-3 py-0 text-slate-500 tabular-nums align-top w-11">
                  {i + 1}
                </td>
                <td className="pr-5 py-0 whitespace-pre">
                  {renderRustLine(line)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function renderRustLine(line: string) {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('//')) {
    return <span className="text-slate-500">{line}</span>;
  }
  if (trimmed.startsWith('#![') || trimmed.startsWith('#[')) {
    return <span className="text-amber-300">{line}</span>;
  }
  // Lightweight safe token coloring without dangerouslySetInnerHTML
  const parts = line.split(/(\b(?:pub|fn|struct|enum|trait|impl|let|mut|const|use|match|if|else|while|for|in|loop|return|extern|unsafe|type|ref|as|where|true|false|Some|None|Ok|Err|Result|Vec|String|Self|self)\b|"[^"]*")/g);
  return parts.map((part, idx) => {
    if (!part) return null;
    if (part.startsWith('"') && part.endsWith('"')) {
      return <span key={idx} className="text-emerald-300">{part}</span>;
    }
    if (
      /^(pub|fn|struct|enum|trait|impl|let|mut|const|use|match|if|else|while|for|in|loop|return|extern|unsafe|type|ref|as|where)$/.test(part)
    ) {
      return <span key={idx} className="text-sky-300">{part}</span>;
    }
    if (/^(true|false|Some|None|Ok|Err|Result|Vec|String|Self|self)$/.test(part)) {
      return <span key={idx} className="text-amber-200">{part}</span>;
    }
    return <span key={idx}>{part}</span>;
  });
}
