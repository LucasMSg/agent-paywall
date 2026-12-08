interface Env {
	AGENT_PUBLIC_JWK: { kty: string; crv: string; x: string; kid?: string };
  }

  const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";
  const DIRECTORY_MEDIA_TYPE = "application/http-message-signatures-directory+json";

  export default {
	async fetch(request, env, ctx) {
	  const { pathname } = new URL(request.url);

	  if (pathname !== DIRECTORY_PATH) {
		return new Response("Not Found", { status: 404 });
	  }

	  return new Response(JSON.stringify({ keys: [env.AGENT_PUBLIC_JWK] }), {
		headers: { "Content-Type": DIRECTORY_MEDIA_TYPE },
	  });
	},
  } satisfies ExportedHandler<Env>;
