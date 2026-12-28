// Source is user input. Only the fixed token classes become markup.
const escape = text => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
const token = /(\/\/[^\n]*|--[^\n]*)|("(?:\\.|[^"\\])*")|\b(vault|const|state|guarded|fn|let|self|require|if|else|pub|use|static|match|mut|return|true|false|theorem|by|exact|cases|intro|induction|with|simp|have)\b|\b(u64|u8|bool|address|[A-Z]\w*)\b|\b([a-z_]\w*)(?=\()|\b(\d[\d_]*)\b|([{}[\]();:,.=+!*%<>/-])/g;
const styles = ["comment", "fn", "kw", "ty", "fn", "num", "sign"];
export function highlight(text) {
  // Avoid creating thousands of DOM nodes for large compiler outputs.
  if (text.length > 24000) return escape(text);
  let result = "", last = 0;
  for (const match of text.matchAll(token)) {
    const style = styles[match.slice(1).findIndex(Boolean)];
    result += escape(text.slice(last, match.index)) + `<span class="${style}">${escape(match[0])}</span>`;
    last = match.index + match[0].length;
  }
  return result + escape(text.slice(last));
}
