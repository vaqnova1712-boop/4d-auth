<?php

namespace Vaqnova\FourDAuth\Laravel;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Vaqnova\FourDAuth\Core\FourD;

final class FourDController
{
    public function __invoke(Request $request, string $action, FourD $fourd): JsonResponse
    {
        $u = $request->user();
        $user = $u ? [
            'id' => (string) $u->getAuthIdentifier(),
            'name' => $u->email ?? $u->name ?? (string) $u->getAuthIdentifier(),
            'display_name' => $u->name ?? null,
        ] : null;

        if (strlen((string) $request->getContent()) > 32000) {
            return response()->json(['ok' => false, 'error' => 'bad_request', 'message' => 'Request too large'], 400);
        }
        [$status, $data] = $fourd->handle($action, $user, $request->json()->all());

        return response()->json($data, $status)->header('Cache-Control', 'no-store');
    }
}
