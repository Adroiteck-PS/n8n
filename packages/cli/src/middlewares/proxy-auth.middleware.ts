import { Logger } from '@n8n/backend-common';
import { GlobalConfig } from '@n8n/config';
import type { APIRequest, AuthenticatedRequest, User } from '@n8n/db';
import { UserRepository } from '@n8n/db';
import { Service } from '@n8n/di';
import { randomBytes } from 'crypto';
import type { NextFunction, Response } from 'express';

import { AuthService } from '@/auth/auth.service';
import { AUTH_COOKIE_NAME } from '@/constants';
import { PasswordUtility } from '@/services/password.utility';

/**
 * Proxy authentication middleware for n8n.
 *
 * Trusts reverse-proxy headers (e.g. from OAuth2 Proxy + Keycloak) to
 * authenticate users. When enabled, it reads the authenticated user's email
 * from a configurable header, auto-creates an n8n account if needed, and
 * issues a JWT session cookie so the user lands in the editor directly.
 *
 * Security: This middleware MUST only be enabled when n8n sits behind a
 * trusted reverse proxy that validates authentication before forwarding.
 * Network policies should ensure n8n is not directly accessible.
 */
@Service()
export class ProxyAuthMiddleware {
	constructor(
		private readonly globalConfig: GlobalConfig,
		private readonly userRepository: UserRepository,
		private readonly authService: AuthService,
		private readonly passwordUtility: PasswordUtility,
		private readonly logger: Logger,
	) {}

	async handle(req: APIRequest, res: Response, next: NextFunction) {
		const config = this.globalConfig.proxyAuth;

		if (!config.enabled) {
			return next();
		}

		const email = req.headers[config.headerEmail.toLowerCase()] as string | undefined;
		if (!email) {
			return next();
		}

		// Skip for healthcheck, static assets, and oauth2 proxy endpoints
		if (
			req.url === '/healthz' ||
			req.url === '/healthz/readiness' ||
			req.url.startsWith('/oauth2/') ||
			req.url.match(/\.(js|css|svg|png|ico|woff2?|ttf|map)$/)
		) {
			return next();
		}

		try {
			// Check if the user already has a valid n8n session cookie
			const existingToken = req.cookies?.[AUTH_COOKIE_NAME];
			if (existingToken) {
				try {
					await this.authService.resolveJwt(
						existingToken,
						req as unknown as AuthenticatedRequest,
						res,
					);
					// Valid session exists — skip re-auth
					return next();
				} catch {
					// Invalid/expired token — fall through to re-authenticate
				}
			}

			// Find or create the user by email
			let user = await this.userRepository.findOne({
				where: { email: email.toLowerCase() },
				relations: ['role'],
			});

			if (!user && config.autoCreate) {
				user = await this.createProxyUser(email, req, config);
			}

			if (!user) {
				this.logger.warn(`Proxy auth: no user found for ${email} and auto-create disabled`);
				return res.status(403).json({ status: 'error', message: 'User not found' });
			}

			// Issue JWT session cookie
			this.authService.issueCookie(res, user, false, req.browserId);

			// Attach user to request so downstream auth middleware accepts it
			(req as unknown as { user: User }).user = user;
			(req as unknown as { authInfo: { usedMfa: boolean } }).authInfo = { usedMfa: false };

			return next();
		} catch (error) {
			this.logger.error('Proxy auth error', { error: (error as Error).message });
			return next();
		}
	}

	private async createProxyUser(
		email: string,
		req: APIRequest,
		config: GlobalConfig['proxyAuth'],
	): Promise<User | null> {
		const nameHeader = req.headers[config.headerName.toLowerCase()] as string | undefined;
		const groupsHeader = req.headers[config.headerGroups.toLowerCase()] as string | undefined;

		// Derive name from header or email
		let firstName = email.split('@')[0];
		let lastName = '';
		if (nameHeader) {
			const parts = nameHeader.split(/[\s.]+/);
			firstName = parts[0] || firstName;
			lastName = parts.slice(1).join(' ');
		}

		// Determine role based on group membership
		const groups = groupsHeader ? groupsHeader.split(',').map((g) => g.trim()) : [];
		const isAdmin = groups.includes(config.adminGroup);
		const roleSlug = isAdmin ? 'global:admin' : 'global:member';

		// Generate a random password — never used since auth is via proxy headers
		const randomPassword = randomBytes(32).toString('hex');
		const hashedPassword = await this.passwordUtility.hash(randomPassword);

		const { user } = await this.userRepository.createUserWithProject({
			email: email.toLowerCase(),
			firstName,
			lastName,
			password: hashedPassword,
			role: { slug: roleSlug },
		});

		this.logger.info(`Proxy auth: created user ${email} with role ${roleSlug}`);
		return user;
	}
}
