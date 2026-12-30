### Security: business services read and write through their own repository, tenant-scoped on the link table too

- The business service endpoints no longer run SQL in the HTTP handler: every statement lives in the business service repository and takes the caller's tenant, and the handler leaves the handler SQL ratchet.
- Linking an asset now reads the service and the asset on the caller's tenant inside the write itself, and unlinking and the linked-asset list reach a link only through a service of the caller's tenant.
- The service list breaks ties on the id, so a page never repeats or skips a service created in the same instant.
- A malformed service or asset id now gets the same 404 as an unknown one instead of a server error. Response bodies are unchanged.
- Docs: none (internal change, the API contract is unchanged)
