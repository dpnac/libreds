// Reading the metadata of a SAML application (SPSSODescriptor), to fill
// the form: only the values LibreDS keeps are taken.

const md = 'urn:oasis:names:tc:SAML:2.0:metadata';
const ds = 'http://www.w3.org/2000/09/xmldsig#';
const postBinding = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST';
const redirectBinding = 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect';

export interface SPMetadata {
	entityID: string;
	/** HTTP-POST assertion consumer services, the default first. */
	acs: string[];
	slo?: { url: string; binding: 'redirect' | 'post' };
	/** Signing certificate (PEM). */
	certificate?: string;
	signedRequests: boolean;
}

/** Reads metadata; a French message when it cannot. */
export function parseSPMetadata(xml: string): SPMetadata | string {
	const doc = new DOMParser().parseFromString(xml.trim(), 'application/xml');
	if (doc.getElementsByTagName('parsererror').length) return 'Métadonnées illisibles : XML invalide.';
	const sp = doc.getElementsByTagNameNS(md, 'SPSSODescriptor')[0];
	let entity = sp?.parentElement ?? null;
	while (entity && !(entity.namespaceURI === md && entity.localName === 'EntityDescriptor')) entity = entity.parentElement;
	if (!sp || !entity) return 'Métadonnées illisibles : pas de description de fournisseur de service (SPSSODescriptor).';
	const entityID = entity.getAttribute('entityID') ?? '';
	if (!entityID) return 'Métadonnées illisibles : entityID absent.';

	const services = [...sp.getElementsByTagNameNS(md, 'AssertionConsumerService')]
		.filter((e) => e.getAttribute('Binding') === postBinding && e.getAttribute('Location'))
		.map((e) => ({ url: e.getAttribute('Location')!, index: Number(e.getAttribute('index') ?? 0), isDefault: e.getAttribute('isDefault') === 'true' }))
		.sort((a, b) => Number(b.isDefault) - Number(a.isDefault) || a.index - b.index);
	if (!services.length) return 'Métadonnées sans adresse de retour en HTTP-POST (AssertionConsumerService) : LibreDS ne répond qu’en HTTP-POST.';

	const sloEls = [...sp.getElementsByTagNameNS(md, 'SingleLogoutService')];
	const sloEl = sloEls.find((e) => e.getAttribute('Binding') === redirectBinding) ?? sloEls.find((e) => e.getAttribute('Binding') === postBinding);
	const slo = sloEl?.getAttribute('Location')
		? { url: sloEl.getAttribute('Location')!, binding: sloEl.getAttribute('Binding') === postBinding ? ('post' as const) : ('redirect' as const) }
		: undefined;

	const keys = [...sp.getElementsByTagNameNS(md, 'KeyDescriptor')];
	const key = keys.find((k) => k.getAttribute('use') === 'signing') ?? keys.find((k) => !k.getAttribute('use')) ?? keys[0];
	const der = key?.getElementsByTagNameNS(ds, 'X509Certificate')[0]?.textContent?.replace(/\s+/g, '') ?? '';
	const certificate = der ? `-----BEGIN CERTIFICATE-----\n${der.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n` : undefined;

	return {
		entityID,
		acs: [...new Set(services.map((s) => s.url))],
		slo,
		certificate,
		signedRequests: sp.getAttribute('AuthnRequestsSigned') === 'true'
	};
}
