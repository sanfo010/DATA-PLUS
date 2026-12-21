import 'package:flutter/material.dart';
import 'device_peer_client.dart';

class SessionCard extends StatelessWidget {
  const SessionCard({super.key, required this.session, required this.stale});

  final DevicePeerSession? session;
  final bool stale;

  String get _label {
    if (stale) return 'État non vérifié';
    return switch (session?.status) {
      'connected' => 'Connecté · échange WireGuard confirmé',
      'connecting' || 'authorized' || 'requested' => 'Connexion en cours',
      'stopping' => 'Arrêt en attente de confirmation',
      'interrupted' => 'Interrompu · reconnexion possible',
      'failed' => 'Échec',
      'stopped' => 'Déconnecté',
      null => 'Aucune session active',
      _ => 'État non vérifié',
    };
  }

  String _volume(BigInt? bytes) {
    if (bytes == null) return 'Mesure indisponible';
    final digits = bytes.toString();
    final number = StringBuffer();
    for (var i = 0; i < digits.length; i++) {
      if (i > 0 && (digits.length - i) % 3 == 0) number.write('\u202f');
      number.write(digits[i]);
    }
    final unit = bytes > BigInt.one ? 'octets' : 'octet';
    return 'Dernier relevé · $number $unit';
  }

  @override
  Widget build(BuildContext context) {
    final current = session;
    final confirmed = !stale && current?.status == 'connected';
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                Icon(confirmed ? Icons.verified : Icons.shield_outlined),
                const SizedBox(width: 12),
                Expanded(
                  child: Semantics(
                    liveRegion: true,
                    child: Text(
                      _label,
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                  ),
                ),
              ],
            ),
            if (current != null && !stale) ...[
              if (current.id.length >= 8)
                Text('Session …${current.id.substring(current.id.length - 8)}'),
              const SizedBox(height: 10),
              Text(
                _volume(current.observedBytes),
                style: Theme.of(context).textTheme.bodyLarge,
              ),
              const SizedBox(height: 4),
              Text(
                'Trafic du tunnel dans les deux sens. Aucun débit du portefeuille.',
                style: Theme.of(context).textTheme.bodySmall,
              ),
            ],
            if (stale)
              const Text(
                'Impossible de récupérer le dernier état. Nouvelle tentative automatique.',
              ),
          ],
        ),
      ),
    );
  }
}
