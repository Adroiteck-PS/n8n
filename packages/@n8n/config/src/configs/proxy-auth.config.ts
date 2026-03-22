import { Config, Env } from '../decorators';

@Config
export class ProxyAuthConfig {
	/** Enable reverse proxy authentication (trusts X-Forwarded-* headers). */
	@Env('N8N_PROXY_AUTH_ENABLED')
	enabled: boolean = false;

	/** Header containing the authenticated user's email address. */
	@Env('N8N_PROXY_AUTH_HEADER_EMAIL')
	headerEmail: string = 'X-Forwarded-Email';

	/** Header containing the authenticated user's display name. */
	@Env('N8N_PROXY_AUTH_HEADER_NAME')
	headerName: string = 'X-Forwarded-Preferred-Username';

	/** Header containing the authenticated user's groups (comma-separated). */
	@Env('N8N_PROXY_AUTH_HEADER_GROUPS')
	headerGroups: string = 'X-Forwarded-Groups';

	/** Automatically create n8n user accounts for authenticated proxy users. */
	@Env('N8N_PROXY_AUTH_AUTO_CREATE')
	autoCreate: boolean = true;

	/** Group name that maps to the global:owner role. Other users get global:member. */
	@Env('N8N_PROXY_AUTH_ADMIN_GROUP')
	adminGroup: string = 'grp-infra-admin';
}
