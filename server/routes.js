import { Router } from 'express';

const bool = (v) => v === true || v === 'true' || v === '1' || v === 1;

/** The app's own API. Only these operations reach OPNsense; there is no generic proxy. */
export function apiRouter(a) {
  const r = Router();

  r.get('/live', (req, res) => res.json(a.live()));

  // Clients
  r.patch('/clients/:mac', (req, res) => res.json(a.updateClient(req.params.mac, req.body)));
  r.delete('/clients/:mac', async (req, res) => res.json(await a.forgetClient(req.params.mac)));
  r.put('/clients/:mac/reservation', async (req, res) => res.json(await a.setReservation(req.params.mac, req.body)));
  r.delete('/clients/:mac/reservation', async (req, res) => res.json(await a.deleteReservation(req.params.mac)));
  r.put('/clients/:mac/policies/:uuid', async (req, res) =>
    res.json(await a.setPolicyMember(req.params.mac, req.params.uuid, bool(req.body?.member), { disconnect: req.body?.disconnect !== false })),
  );
  r.put('/clients/:mac/internet', async (req, res) =>
    res.json(await a.setPaused(req.params.mac, bool(req.body?.paused), { disconnect: req.body?.disconnect !== false })),
  );
  r.put('/clients/:mac/known', async (req, res) =>
    res.json(await a.setKnown(req.params.mac, bool(req.body?.known), { disconnect: req.body?.disconnect !== false })),
  );
  r.post('/clients/:mac/fix', async (req, res) => res.json(await a.fixClient(req.params.mac)));
  r.post('/clients/:mac/disconnect', async (req, res) => res.json(await a.disconnectClient(req.params.mac)));
  r.get('/clients/:mac/queries', async (req, res) => res.json(await a.clientQueries(req.params.mac)));

  // Block rules (Unbound DNS blocklist policies)
  r.get('/blocking', async (req, res) => res.json(await a.blockingInfo()));
  r.post('/blocking', async (req, res) => res.json(await a.savePolicy(null, req.body)));
  r.put('/blocking/:uuid', async (req, res) => res.json(await a.savePolicy(req.params.uuid, req.body)));
  r.put('/blocking/:uuid/enabled', async (req, res) => res.json(await a.setPolicyEnabled(req.params.uuid, bool(req.body?.enabled))));
  r.post('/blocking/:uuid/domains', async (req, res) => res.json(await a.addPolicyDomains(req.params.uuid, req.body?.domains)));
  r.delete('/blocking/:uuid', async (req, res) => res.json(await a.deletePolicy(req.params.uuid)));

  // Access: who can reach what (firewall rules + their aliases), known devices only
  r.get('/access', async (req, res) => res.json(await a.accessInfo()));
  r.put('/access/known-only', async (req, res) => res.json(await a.setKnownOnly(req.body)));
  r.post('/access/rules', async (req, res) => res.json(await a.saveAccess(null, req.body)));
  r.put('/access/rules/:uuid', async (req, res) => res.json(await a.saveAccess(req.params.uuid, req.body)));

  // Firewall rules
  r.get('/firewall', async (req, res) => res.json(await a.firewallInfo()));
  r.post('/firewall/rules', async (req, res) => res.json(await a.createRule(req.body)));
  r.put('/firewall/rules/:uuid', async (req, res) => res.json(await a.updateRule(req.params.uuid, req.body)));
  r.put('/firewall/rules/:uuid/enabled', async (req, res) => res.json(await a.setRuleEnabled(req.params.uuid, bool(req.body?.enabled))));
  r.post('/firewall/rules/:uuid/move', async (req, res) => res.json(await a.moveRule(req.params.uuid, req.body?.direction)));
  r.delete('/firewall/rules/:uuid', async (req, res) => res.json(await a.deleteRule(req.params.uuid)));

  // Aliases
  r.get('/aliases', async (req, res) => res.json(await a.aliasesInfo()));
  r.get('/aliases/:uuid', async (req, res) => res.json(await a.aliasDetail(req.params.uuid)));
  r.post('/aliases', async (req, res) => res.json(await a.saveAlias(null, req.body)));
  r.put('/aliases/:uuid', async (req, res) => res.json(await a.saveAlias(req.params.uuid, req.body)));
  r.delete('/aliases/:uuid', async (req, res) => res.json(await a.deleteAlias(req.params.uuid)));

  // DNS
  r.get('/dns/queries', async (req, res) =>
    res.json(await a.dnsQueries({ q: req.query.q, client: req.query.client, limit: req.query.limit, blocked: bool(req.query.blocked) })),
  );
  r.get('/dns/stats', async (req, res) => res.json(await a.dnsStats()));
  r.get('/dns/hosts', async (req, res) => res.json(await a.dnsHosts()));
  r.post('/dns/hosts', async (req, res) => res.json(await a.saveDnsHost(null, req.body)));
  r.put('/dns/hosts/:uuid', async (req, res) => res.json(await a.saveDnsHost(req.params.uuid, req.body)));
  r.delete('/dns/hosts/:uuid', async (req, res) => res.json(await a.deleteDnsHost(req.params.uuid)));
  r.put('/dns/cache-flush', async (req, res) => res.json(await a.setCacheFlush(bool(req.body?.enabled))));
  r.post('/dns/restart', async (req, res) => res.json(await a.restartDns()));

  return r;
}
