import { Fragment } from "react";
import { Table, TableContainer, TBody, TD, TH, THead } from "../ui";

/**
 * Renders a copilot answer: paragraphs, "Label: value" lines and compact pipe tables,
 * the only structures the backend's answers use (app/copilot/format.py). Everything is
 * rendered as React text nodes, never as HTML, so nothing in an answer can inject markup.
 */

type Block =
  | { kind: "paragraph"; text: string }
  | { kind: "labels"; rows: [string, string][] }
  | { kind: "table"; header: string[]; rows: string[][] };

const LABEL_LINE = /^([A-Z][A-Za-z0-9 ()/&'-]{0,40}):\s+(.+)$/;
const SEPARATOR_ROW = /^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?$/;
const NUMERIC = /^-?\d[\d,]*(\.\d+)?%?$/;

function cells(line: string): string[] {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((cell) => cell.trim());
}

function parseNarrative(text: string): Block[] {
  return text
    .split(/\n\s*\n/)
    .map((chunk) => chunk.split("\n").map((line) => line.trim()).filter(Boolean))
    .filter((lines) => lines.length > 0)
    .map((lines): Block => {
      if (lines.length >= 2 && lines.every((line) => line.startsWith("|"))) {
        const body = lines.filter((line) => !SEPARATOR_ROW.test(line));
        const [header, ...rows] = body.map(cells);
        return { kind: "table", header, rows };
      }
      if (lines.length >= 2 && lines.every((line) => LABEL_LINE.test(line))) {
        return {
          kind: "labels",
          rows: lines.map((line) => {
            const match = LABEL_LINE.exec(line)!;
            return [match[1], match[2]];
          }),
        };
      }
      return { kind: "paragraph", text: lines.join(" ") };
    });
}

/** Only **bold** is honoured; any other markdown shows as typed. */
function Inline({ text }: { text: string }) {
  const parts = text.split(/(\*\*[^*]+\*\*)/g);
  return (
    <>
      {parts.map((part, i) =>
        part.startsWith("**") && part.endsWith("**") && part.length > 4 ? (
          <strong key={i} className="font-semibold">
            {part.slice(2, -2)}
          </strong>
        ) : (
          <Fragment key={i}>{part}</Fragment>
        )
      )}
    </>
  );
}

export default function CopilotNarrative({ text }: { text: string }) {
  const blocks = parseNarrative(text);
  return (
    <div className="flex flex-col gap-3 text-sm text-fg">
      {blocks.map((block, i) => {
        if (block.kind === "table") {
          const numeric = block.header.map((_, col) =>
            block.rows.length > 0 && block.rows.every((row) => NUMERIC.test(row[col] ?? ""))
          );
          return (
            <TableContainer key={i} className="rounded-lg border border-line">
              <Table>
                <THead>
                  <tr>
                    {block.header.map((cell, col) => (
                      <TH key={col} className={numeric[col] ? "text-right" : undefined}>
                        <Inline text={cell} />
                      </TH>
                    ))}
                  </tr>
                </THead>
                <TBody>
                  {block.rows.map((row, r) => (
                    <tr key={r}>
                      {block.header.map((_, col) => (
                        <TD
                          key={col}
                          className={numeric[col] ? "text-right tabular-nums" : "text-fg-secondary"}
                        >
                          <Inline text={row[col] ?? ""} />
                        </TD>
                      ))}
                    </tr>
                  ))}
                </TBody>
              </Table>
            </TableContainer>
          );
        }
        if (block.kind === "labels") {
          return (
            <dl key={i} className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
              {block.rows.map(([label, value]) => (
                <Fragment key={label}>
                  <dt className="text-fg-secondary">{label}</dt>
                  <dd>
                    <Inline text={value} />
                  </dd>
                </Fragment>
              ))}
            </dl>
          );
        }
        return (
          <p key={i}>
            <Inline text={block.text} />
          </p>
        );
      })}
    </div>
  );
}
