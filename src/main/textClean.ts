// Patterns shared by the in-page preview extractor and the stored-preview cleanup.
// (The extractor runs inside web pages, so it receives these as strings.)

/** Inline stock tickers, e.g. "NVDA -0.44% decrease; down pointing triangle". */
export const TICKER_SOURCE = String.raw`\b[A-Z.]{1,6} [-+]?\d+(\.\d+)?% (increase|decrease); (up|down) pointing triangle\s*`;
/** Paywall and bot-check boilerplate that isn't article text. */
export const BOILERPLATE_SOURCE = String.raw`(subscribe|subscription|per month|per week|digital access|sign in to|create (a free|an) account|already a subscriber|unlock this article|supports javascript|are you a robot|unusual activity|verify you are|premium access|for inquiries related to this message|contact our support team)`;

/** Labels sites put inside a headline link, some only for screen readers: "opinion content. The FT View. Title", "EXCLUSIVE Title". */
const LABEL = /^(?:(?:opinion content|FT investigations|the FT view|lex)\.(?:\s+|$)|exclusive\s*[|:]\s*)/i;
const LABEL_UPPER = /^EXCLUSIVE\s+(?=\S+\s)/;
/** A photo credit on its own: "Chris Ratcliffe/Bloomberg". */
const CREDIT = /^[\p{L}.'’\- ]{2,60}\/(Bloomberg|Getty Images|Reuters|AFP|AP|Associated Press|Shutterstock|Redux)\b[^a-z]*$/u;

/** The headline without its labels ('' when nothing but a label or a photo credit is left), and whether a label said it's opinion. */
export function cleanHeadline(raw: string): { headline: string; opinion: boolean } {
  let headline = raw.trim();
  let opinion = false;
  for (let i = 0; i < 4; i++) {
    const m = LABEL.exec(headline) ?? LABEL_UPPER.exec(headline);
    if (!m) break;
    if (/^(opinion content|the FT view)/i.test(m[0])) opinion = true;
    headline = headline.slice(m[0].length).trim();
  }
  return { headline: CREDIT.test(headline) ? '' : headline, opinion };
}
