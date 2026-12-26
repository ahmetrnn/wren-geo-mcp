// wren_generate_schema: deterministic JSON-LD for five common types. Same input -> byte-identical output.
// Only fields the caller supplies are emitted; nothing is invented (no fake ratings, prices or dates).

export const SCHEMA_TYPES = ['Organization', 'SoftwareApplication', 'FAQPage', 'Article', 'LocalBusiness'];

const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
const str = (v) => (typeof v === 'string' ? v.trim() : typeof v === 'number' ? String(v) : '');
const isUrl = (v) => {
  try {
    const u = new URL(v);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
};
const isIsoDate = (v) => /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$/.test(v) && !Number.isNaN(Date.parse(v));
const list = (v) => (Array.isArray(v) ? v : v === undefined || v === null || v === '' ? [] : [v]).map(str).filter(Boolean);

function makeCtx(data) {
  const notes = [];
  const used = new Set();
  const get = (key) => {
    used.add(key);
    return data[key];
  };
  return {
    notes,
    used,
    get,
    error: (field, message) => notes.push({ level: 'error', field, message }),
    warn: (field, message) => notes.push({ level: 'warning', field, message }),
    info: (field, message) => notes.push({ level: 'info', field, message }),
    text(key, { required = false, recommended = false, max } = {}) {
      const v = str(get(key));
      if (!v) {
        if (required) this.error(key, `${key} is required.`);
        else if (recommended) this.warn(key, `${key} is recommended.`);
        return undefined;
      }
      if (max && [...v].length > max) this.warn(key, `${key} is longer than ${max} characters.`);
      return v;
    },
    url(key, { required = false, recommended = false } = {}) {
      const v = str(get(key));
      if (!v) {
        if (required) this.error(key, `${key} is required (absolute URL).`);
        else if (recommended) this.warn(key, `${key} is recommended (absolute URL).`);
        return undefined;
      }
      if (!isUrl(v)) {
        this.error(key, `${key} must be an absolute http(s) URL; got "${v.slice(0, 100)}".`);
        return undefined;
      }
      return v;
    },
    date(key, { required = false, recommended = false } = {}) {
      const v = str(get(key));
      if (!v) {
        if (required) this.error(key, `${key} is required (ISO 8601 date, e.g. 2026-12-23).`);
        else if (recommended) this.warn(key, `${key} is recommended (ISO 8601 date).`);
        return undefined;
      }
      if (!isIsoDate(v)) {
        this.error(key, `${key} must be an ISO 8601 date such as 2026-12-23; got "${v.slice(0, 40)}".`);
        return undefined;
      }
      return v;
    },
    urls(key, { recommended = false } = {}) {
      const vals = list(get(key));
      if (!vals.length && recommended) this.warn(key, `${key} is recommended (profile URLs such as LinkedIn, GitHub, Wikidata).`);
      const good = vals.filter(isUrl);
      for (const bad of vals.filter((v) => !isUrl(v))) this.error(key, `${key} entry is not an absolute URL: "${bad.slice(0, 100)}".`);
      return good.length ? good : undefined;
    },
  };
}

function postalAddress(ctx, key, { required = false, recommended = false } = {}) {
  const a = ctx.get(key);
  if (a === undefined || a === null || a === '') {
    if (required) ctx.error(key, `${key} is required (streetAddress, addressLocality, postalCode, addressCountry).`);
    else if (recommended) ctx.warn(key, `${key} is recommended.`);
    return undefined;
  }
  if (typeof a === 'string') {
    ctx.warn(key, `${key} given as one string; split it into streetAddress, addressLocality, postalCode and addressCountry for better parsing.`);
    return { '@type': 'PostalAddress', streetAddress: a.trim() };
  }
  if (!isObj(a)) return ctx.error(key, `${key} must be an object.`), undefined;
  const out = { '@type': 'PostalAddress' };
  for (const f of ['streetAddress', 'addressLocality', 'addressRegion', 'postalCode', 'addressCountry']) {
    const v = str(a[f]);
    if (v) out[f] = v;
    else if (f !== 'addressRegion') ctx.warn(`${key}.${f}`, `${key}.${f} is recommended.`);
  }
  return out;
}

function personOrOrg(v, fallbackType = 'Person') {
  if (typeof v === 'string' && v.trim()) return { '@type': fallbackType, name: v.trim() };
  if (isObj(v) && str(v.name)) {
    const out = { '@type': ['Person', 'Organization'].includes(v.type) ? v.type : fallbackType, name: str(v.name) };
    if (isUrl(str(v.url))) out.url = str(v.url);
    return out;
  }
  return undefined;
}

function offers(ctx, key) {
  const raw = ctx.get(key);
  if (raw === undefined || raw === null) return ctx.warn(key, `${key} is recommended (price and priceCurrency, e.g. { "price": "29", "priceCurrency": "USD" }).`), undefined;
  const arr = Array.isArray(raw) ? raw : [raw];
  const out = [];
  arr.forEach((o, i) => {
    if (!isObj(o)) return ctx.error(`${key}[${i}]`, 'Each offer must be an object.');
    const price = str(o.price);
    const cur = str(o.priceCurrency).toUpperCase();
    if (!price || Number.isNaN(Number(price))) return ctx.error(`${key}[${i}].price`, 'price must be a number such as "29" or "0".');
    if (!/^[A-Z]{3}$/.test(cur)) return ctx.error(`${key}[${i}].priceCurrency`, 'priceCurrency must be a 3-letter ISO 4217 code such as USD.');
    const offer = { '@type': 'Offer', price, priceCurrency: cur };
    if (str(o.name)) offer.name = str(o.name);
    if (isUrl(str(o.url))) offer.url = str(o.url);
    out.push(offer);
  });
  return out.length ? (out.length === 1 ? out[0] : out) : undefined;
}

function rating(ctx, key) {
  const r = ctx.get(key);
  if (r === undefined) return undefined;
  if (!isObj(r) || !(Number(r.ratingValue) > 0) || !(Number(r.ratingCount || r.reviewCount) > 0)) {
    ctx.error(key, `${key} needs ratingValue and ratingCount from real, visible reviews; it was left out.`);
    return undefined;
  }
  ctx.info(key, 'Only publish aggregateRating when the same reviews are visible on the page; invented ratings break search guidelines.');
  const out = { '@type': 'AggregateRating', ratingValue: String(r.ratingValue), ratingCount: String(r.ratingCount || r.reviewCount) };
  if (r.bestRating !== undefined) out.bestRating = String(r.bestRating);
  return out;
}

const BUILDERS = {
  Organization(ctx) {
    return {
      name: ctx.text('name', { required: true }),
      legalName: ctx.text('legalName'),
      url: ctx.url('url', { required: true }),
      logo: ctx.url('logo', { recommended: true }),
      description: ctx.text('description', { recommended: true }),
      foundingDate: ctx.date('foundingDate'),
      email: ctx.text('email'),
      telephone: ctx.text('telephone'),
      address: postalAddress(ctx, 'address'),
      sameAs: ctx.urls('sameAs', { recommended: true }),
    };
  },
  SoftwareApplication(ctx) {
    const category = ctx.text('applicationCategory', { recommended: true });
    if (category && !/Application$/.test(category)) ctx.info('applicationCategory', 'Google expects values such as BusinessApplication, DeveloperApplication or UtilitiesApplication.');
    return {
      name: ctx.text('name', { required: true }),
      description: ctx.text('description', { recommended: true }),
      url: ctx.url('url', { recommended: true }),
      applicationCategory: category,
      operatingSystem: ctx.text('operatingSystem', { recommended: true }),
      offers: offers(ctx, 'offers'),
      aggregateRating: rating(ctx, 'aggregateRating'),
      publisher: personOrOrg(ctx.get('publisher'), 'Organization'),
      sameAs: ctx.urls('sameAs'),
    };
  },
  FAQPage(ctx) {
    const raw = ctx.get('questions') ?? ctx.get('mainEntity');
    ctx.used.add('mainEntity');
    const qs = Array.isArray(raw) ? raw : [];
    if (!qs.length) ctx.error('questions', 'questions is required: [{ "question": "...", "answer": "..." }].');
    const mainEntity = [];
    qs.forEach((q, i) => {
      const question = str(q?.question ?? q?.name);
      const answer = str(q?.answer ?? q?.text);
      if (!question || !answer) return ctx.error(`questions[${i}]`, 'Each item needs a non-empty question and answer; this one was left out.');
      mainEntity.push({ '@type': 'Question', name: question, acceptedAnswer: { '@type': 'Answer', text: answer } });
    });
    if (mainEntity.length) ctx.info('questions', 'Every question and answer must also be visible on the page itself.');
    return { mainEntity: mainEntity.length ? mainEntity : undefined };
  },
  Article(ctx) {
    const author = personOrOrg(ctx.get('author'));
    if (!author) ctx.warn('author', 'author is recommended (a name, or { "name": "...", "url": "..." }).');
    const publisher = personOrOrg(ctx.get('publisher'), 'Organization');
    const logo = ctx.url('publisherLogo');
    if (publisher && logo) publisher.logo = { '@type': 'ImageObject', url: logo };
    const url = ctx.url('url', { recommended: true });
    const datePublished = ctx.date('datePublished', { recommended: true });
    const dateModified = ctx.date('dateModified');
    if (datePublished && dateModified && Date.parse(dateModified) < Date.parse(datePublished)) ctx.warn('dateModified', 'dateModified is earlier than datePublished.');
    return {
      headline: ctx.text('headline', { required: true, max: 110 }),
      description: ctx.text('description'),
      image: ctx.urls('image', { recommended: false }) ?? (ctx.warn('image', 'image is recommended (absolute URL).'), undefined),
      author,
      publisher,
      datePublished,
      dateModified,
      mainEntityOfPage: url ? { '@type': 'WebPage', '@id': url } : undefined,
    };
  },
  LocalBusiness(ctx) {
    const geo = ctx.get('geo');
    let geoOut;
    if (geo !== undefined) {
      const lat = Number(geo?.latitude);
      const lng = Number(geo?.longitude);
      if (Number.isFinite(lat) && Number.isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180) geoOut = { '@type': 'GeoCoordinates', latitude: lat, longitude: lng };
      else ctx.error('geo', 'geo needs numeric latitude (-90..90) and longitude (-180..180).');
    }
    return {
      name: ctx.text('name', { required: true }),
      description: ctx.text('description'),
      url: ctx.url('url', { recommended: true }),
      image: ctx.urls('image') ?? (ctx.warn('image', 'image is recommended (absolute URL).'), undefined),
      telephone: ctx.text('telephone', { recommended: true }),
      email: ctx.text('email'),
      priceRange: ctx.text('priceRange'),
      address: postalAddress(ctx, 'address', { required: true }),
      geo: geoOut,
      openingHours: list(ctx.get('openingHours')).length ? list(ctx.get('openingHours')) : (ctx.warn('openingHours', 'openingHours is recommended, e.g. ["Mo-Fr 09:00-17:00"].'), undefined),
      sameAs: ctx.urls('sameAs'),
    };
  },
};

/** Build the JSON-LD. Returns { ok, type, jsonLd, json, snippet, notes, valid }. */
export function generateSchema(type, data) {
  if (!SCHEMA_TYPES.includes(type)) {
    return { ok: false, error: `type must be one of: ${SCHEMA_TYPES.join(', ')}.` };
  }
  if (!isObj(data)) return { ok: false, error: 'data must be an object with the fields for this type.' };
  const ctx = makeCtx(data);
  let schemaType = type;
  if (type === 'LocalBusiness') {
    const sub = str(ctx.get('businessType'));
    if (sub) {
      if (/^[A-Z][A-Za-z]+$/.test(sub)) schemaType = sub;
      else ctx.error('businessType', 'businessType must be a schema.org type name such as Dentist or Restaurant.');
    }
  }
  const body = BUILDERS[type](ctx);
  const jsonLd = { '@context': 'https://schema.org', '@type': schemaType };
  for (const [k, v] of Object.entries(body)) if (v !== undefined) jsonLd[k] = v;
  const ignored = Object.keys(data).filter((k) => !ctx.used.has(k)).sort();
  if (ignored.length) ctx.info('data', `Ignored fields not used for ${type}: ${ignored.join(', ')}.`);
  const json = JSON.stringify(jsonLd, null, 2);
  // Escape "<" so a value containing "</script>" cannot break out of the script tag.
  const safe = json.replace(/</g, '\\u003c');
  const errors = ctx.notes.filter((n) => n.level === 'error');
  return {
    ok: true,
    type: schemaType,
    valid: errors.length === 0,
    jsonLd,
    json,
    snippet: `<script type="application/ld+json">\n${safe}\n</script>`,
    notes: ctx.notes,
  };
}

export function schemaSummary(r) {
  const errs = r.notes.filter((n) => n.level === 'error');
  const warns = r.notes.filter((n) => n.level === 'warning');
  const infos = r.notes.filter((n) => n.level === 'info');
  return [
    `${r.type} JSON-LD: ${r.valid ? 'all required fields present' : `${errs.length} problem(s) to fix before publishing`}${warns.length ? `, ${warns.length} recommended field(s) missing` : ''}.`,
    '',
    r.snippet,
    '',
    ...errs.map((n) => `[error] ${n.message}`),
    ...warns.map((n) => `[recommended] ${n.message}`),
    ...infos.map((n) => `[note] ${n.message}`),
    '',
    'Paste the snippet into the page <head> or <body>; check it with https://validator.schema.org.',
  ].join('\n').replace(/\n{3,}/g, '\n\n');
}
