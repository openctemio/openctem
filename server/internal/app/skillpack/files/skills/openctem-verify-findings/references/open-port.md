# An open port or a service

The question is not only "is it open" but "should this be reachable from there".

## Collect

- Is the port in the current list of the asset, and which service answers on it?
- When did a port scan last work?
- Is the asset meant to be public?
- What does the organization allow from the internet?

A check of your own proves little: whether a port answers depends on where you stand. Do one connection attempt only if the target may be tested and the person agreed, and say from where you tried.

## Decide

| Result | Evidence it needs |
|---|---|
| real | The service is identified, a scan after the last change saw it, and nothing says that it should be reachable. Databases, remote desktop, file shares and management pages from the internet are real unless a rule allows them |
| false positive, `detection_error` | Nothing stands behind the port: for example the address answers on every port, or the recorded answer is that of a firewall |
| needs a person | It is open and may be intended. An exception is an accepted risk that the owner requests with a reason and an end, not a false positive |
| not enough data | The service is unknown, or the owner changed something and no scan worked after that |

A port that was open and is closed now is not a false positive. It was fixed: say so in the comment. The next scan or a person closes it.
