import { TrustCheckResult, type ListTrustFilesResponse, type TrustFile } from '../gen/ritueel/local/v1alpha1/inspect_service_pb';
import { isDemo } from '../api/client';
import { useSummary, useTrustFiles } from '../api/hooks';
import { CAPS } from '../lib/caps';
import { daysBetween, inDays, plural } from '../lib/format';
import { href } from '../lib/route';
import { safeString } from '../lib/safe';
import { TRUST_CHECK_WORD, TRUST_KIND_WORD } from '../lib/words';
import { Cmd, DEMO_COMMAND_NOTE } from '../ui/Cmd';
import { DataTable, type Column } from '../ui/DataTable';
import { Glyph, type SevKey } from '../ui/Glyph';
import { Page, Parts } from '../ui/Page';
import { Day, ReadTime } from '../ui/ReadTime';
import { Empty, Load } from '../ui/Sec';
import { T } from '../ui/T';

// Trust set: what outsiders install now, the check of each file and the
// command that verifies it. First, in one line, whether anything needs
// attention; then the set; then one table, one line for each file of the newest
// trust set, the worst check first. The command of a file opens under its line.
// The page only shows: every command is text with a Copy control, and the page
// checks nothing itself.

function levelOf(r: TrustCheckResult): SevKey {
  switch (r) {
    case TrustCheckResult.PASSED:
      return 'ok';
    case TrustCheckResult.PASSED_WITH_WARNING:
      return 'alert';
    case TrustCheckResult.FAILED:
      return 'critical';
    default:
      return 'info';
  }
}

const RANK: Record<SevKey, number> = { critical: 0, alert: 1, notice: 2, info: 3, ok: 4 };

/** The files with the worst check first; files with the same check keep their order. */
const worstFirst = (files: TrustFile[]) => [...files].sort((a, b) => RANK[levelOf(a.checkResult)] - RANK[levelOf(b.checkResult)]);

function makeColumns(d: ListTrustFilesResponse): Column<TrustFile>[] {
  return [
    {
      key: 'file',
      header: 'File',
      width: 26,
      render: (f) => (
        <>
          <span className="font-mono font-semibold [overflow-wrap:anywhere]">
            <T cap={CAPS['TrustFile.name']}>{f.name}</T>
          </span>
          <span className="block font-mono text-[0.8125rem] text-dim [overflow-wrap:anywhere]">
            <T cap={CAPS['TrustFile.path']}>{f.path}</T>
          </span>
          {f.checkDetail ? (
            <span className="mt-1 block max-w-[62ch] text-dim">
              <T cap={CAPS['TrustFile.check_detail']}>{f.checkDetail}</T>
            </span>
          ) : null}
        </>
      ),
    },
    { key: 'kind', header: 'Kind', width: 7, render: (f) => TRUST_KIND_WORD[f.kind] },
    {
      key: 'ends',
      header: 'Ends',
      width: 7,
      render: (f) =>
        f.validUntil ? (
          <>
            <Day ts={f.validUntil} />
            <span className="block text-dim">{inDays(daysBetween(d.readAt, f.validUntil))}</span>
          </>
        ) : (
          <span className="text-dim">no end date</span>
        ),
    },
    {
      key: 'check',
      header: 'Check',
      width: 7,
      render: (f) => (
        <span className="inline-flex items-baseline gap-1.5">
          <span className="mt-[3px] flex self-start">
            <Glyph level={levelOf(f.checkResult)} size={14} />
          </span>
          <span>{TRUST_CHECK_WORD[f.checkResult]}</span>
        </span>
      ),
    },
  ];
}

/** Under the line of a file: the command that checks it, closed until it is asked for. */
function CheckCommand({ f }: { f: TrustFile }) {
  if (!f.verifyCommand) return <p className="max-w-[56ch] text-dim">No command: a personal bundle has no root list to check this file against.</p>;
  return (
    <details>
      <summary className="inline-flex min-h-11 cursor-pointer items-center font-semibold text-accent underline underline-offset-4 lg:min-h-6">
        Show the command that checks this file
        <span className="sr-only">
          : <T cap={CAPS['TrustFile.name']}>{f.name}</T>
        </span>
      </summary>
      <div className="mt-1">
        <Cmd label={`Check this file in the terminal: ${safeString(f.name, CAPS['TrustFile.name#cmd'])}`} note={false} wide>
          {f.verifyCommand}
        </Cmd>
      </div>
    </details>
  );
}

/** The answer to "does anything need me?": the failed and warned files, or that all checks passed, and the file that ends first. */
function Attention({ d }: { d: ListTrustFilesResponse }) {
  const count = (r: TrustCheckResult) => d.files.filter((f) => f.checkResult === r).length;
  const failed = count(TrustCheckResult.FAILED);
  const warned = count(TrustCheckResult.PASSED_WITH_WARNING);
  const passed = count(TrustCheckResult.PASSED);
  const rest = d.files.length - failed - warned - passed;
  const level: SevKey = failed > 0 ? 'critical' : warned > 0 ? 'alert' : rest > 0 ? 'info' : 'ok';
  const text =
    failed + warned + rest === 0
      ? d.files.length === 1
        ? 'The one check passed.'
        : `All ${d.files.length} checks passed.`
      : [
          failed > 0 ? `${plural(failed, 'file')} failed the check` : '',
          warned > 0 ? `${plural(warned, 'file')} passed with a warning` : '',
          rest > 0 ? `${plural(rest, 'file')} not checked` : '',
        ]
          .filter(Boolean)
          .join(', ') + '.';
  const next = d.files.filter((f) => f.validUntil).sort((a, b) => Number(a.validUntil!.seconds - b.validUntil!.seconds))[0];
  return (
    <div className="mb-3 space-y-1 text-[0.9375rem]">
      <p role={failed > 0 ? 'alert' : undefined} className={`flex items-center gap-2 text-base font-bold ${failed > 0 ? 'text-critical' : ''}`}>
        <Glyph level={level} size={18} /> {text}
      </p>
      {next?.validUntil ? (
        <p className="max-w-[62ch]">
          First to end:{' '}
          <span className="font-mono [overflow-wrap:anywhere]">
            <T cap={CAPS['TrustFile.name']}>{next.name}</T>
          </span>{' '}
          on <Day ts={next.validUntil} />, {inDays(daysBetween(d.readAt, next.validUntil))}.
        </p>
      ) : null}
    </div>
  );
}

/** The newest set and who checks it. */
function Facts({ d }: { d: ListTrustFilesResponse }) {
  return (
    <div className="mb-3 space-y-1 text-[0.9375rem]">
      {d.trustSequence > 0 ? (
        <p className="[overflow-wrap:anywhere]">
          Set <T cap={CAPS['ListTrustFilesResponse.set_name']}>{d.setName}</T>, written <Day ts={d.writtenAt} />
          {d.ceremonyId ? (
            <>
              {' '}
              by ceremony{' '}
              <a className="tap font-semibold text-accent underline underline-offset-4" href={href.history(d.ceremonyId)}>
                <T cap={CAPS['Ceremony.id']}>{d.ceremonyId}</T>
              </a>
            </>
          ) : null}
        </p>
      ) : null}
      <p className="max-w-[62ch] text-dim">Hosts and relying parties check these files with ritueel verify.</p>
    </div>
  );
}

export function Trust() {
  const res = useTrustFiles();
  const summary = useSummary();
  const d = res.state === 'ready' ? res.data : undefined;
  const bundle = summary.state === 'ready' ? summary.data.bundle?.name : undefined;
  return (
    <Page
      title="Trust set"
      purpose="The files that others install, and the check of each one."
      line={
        d ? (
          <Parts>
            {bundle ? <T cap={CAPS['Bundle.name']}>{bundle}</T> : null}
            <ReadTime ts={d.readAt} />
          </Parts>
        ) : undefined
      }
    >
      <Load
        res={res}
        what="the trust set"
        isEmpty={(r) => r.files.length === 0}
        empty={
          <Empty title="No trust set yet." command={{ text: 'ritueel apply', label: 'Make the plan in the terminal' }}>
            <p>The first ceremony writes set 1.</p>
          </Empty>
        }
      >
        {(r) => (
          <div className="min-w-0">
            <Attention d={r} />
            <Facts d={r} />
            <div className="min-w-0">
              <DataTable
                caption="Files of the newest trust set."
                rows={worstFirst(r.files)}
                rowKey={(f) => f.path}
                columns={makeColumns(r)}
                detail={(f) => <CheckCommand f={f} />}
              />
              {isDemo && r.files.some((f) => f.verifyCommand) ? (
                <p className="mt-2 max-w-[56ch] text-sm text-dim">{DEMO_COMMAND_NOTE}</p>
              ) : null}
            </div>
          </div>
        )}
      </Load>
    </Page>
  );
}
