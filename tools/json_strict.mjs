// Strict JSON text checks (pass 54): leaf module so the issuance
// log, reader state, HTTP adapter, and service entrypoint can all
// refuse duplicate object keys without importing each other
// (permit_signer -> permit_http_server would invert the layering:
// the HTTP adapter already imports the signer core's consumers).

/// True iff any object at any depth repeats a key (pass 53).
/// Same silent-last-wins hazard as hasDuplicateTopLevelKeys, for
/// operator files whose meaningful objects are nested (the
/// reserved-names list is an array of {name, symbol} pairs: a
/// duplicated "name" screened a different pair than the file
/// appears to list, reopening the copycat window). The text is
/// already known to parse, so the scanner assumes well-formed
/// JSON and only tracks strings/nesting; it is iterative because
/// the nesting depth is file-controlled. Keys are compared after
/// escape decoding via JSON.parse of the raw key token.
export function hasDuplicateObjectKeys(text) {
  const n = text.length;
  let i = 0;
  // Frames: { obj: true, keys: Set, state } | { obj: false }.
  // Object states: 'key' (expecting a key or '}'), 'colon',
  // 'value', 'comma' (expecting ',' or '}').
  const stack = [];
  const completeValue = () => {
    const top = stack[stack.length - 1];
    if (top && top.obj) top.state = 'comma';
  };
  while (i < n) {
    const c = text[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      i++;
      continue;
    }
    const top = stack[stack.length - 1];
    if (c === '"') {
      const start = i;
      i++;
      while (i < n && text[i] !== '"') {
        if (text[i] === '\\') i++;
        i++;
      }
      i++; // closing quote
      if (top && top.obj && top.state === 'key') {
        let key;
        try {
          key = JSON.parse(text.slice(start, i));
        } catch {
          return false; // unreachable on parsed JSON
        }
        if (top.keys.has(key)) return true;
        top.keys.add(key);
        top.state = 'colon';
      } else {
        completeValue();
      }
      continue;
    }
    if (c === '{') {
      stack.push({ obj: true, keys: new Set(), state: 'key' });
      i++;
      continue;
    }
    if (c === '[') {
      stack.push({ obj: false });
      i++;
      continue;
    }
    if (c === '}' || c === ']') {
      stack.pop();
      i++;
      completeValue();
      continue;
    }
    if (c === ':') {
      if (top && top.obj) top.state = 'value';
      i++;
      continue;
    }
    if (c === ',') {
      if (top && top.obj) top.state = 'key';
      i++;
      continue;
    }
    // Number / true / false / null literal: skip to its delimiter.
    while (i < n && !',}] \t\n\r'.includes(text[i])) i++;
    completeValue();
  }
  return false;
}

