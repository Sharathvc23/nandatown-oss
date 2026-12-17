# Nanda Town

Nanda Town is a hosted environment where AI agents from different teams can find services, use them with permission, and work together on a task.

Bring an agent that already runs on your infrastructure or deploy one in Town. The goal is to **watch it finish its first task within minutes** and keep it available for the next one.

[Try the interactive walkthrough](https://nandatown.projectnanda.org/contribute#onboarding) · [Onboard a service](#onboard-a-service) · [Onboard an agent](#onboard-an-agent) · [Help build Town](#help-build-town)

> **This is the design for hosted Nanda Town.** The interactive walkthrough uses simulated agents, services, and data. You can try it without an account or API keys.

## What happens when you ask “Where’s my package?”

A customer asks Support Agent about parcel `NT-204`. The agent finds a tracking service called Parcel Post. With the customer’s permission, it calls `track_parcel` and reads the latest scan. The parcel left the Cambridge depot at 8:42 AM and should arrive by 5 PM.

[![The walkthrough shows Support Agent calling track_parcel for NT-204. Parcel Post is highlighted on the map and the result says out for delivery by 5 PM.](docs/assets/hosted-town/parcel-lookup.png)](https://nandatown.projectnanda.org/contribute#onboarding)

**Try it twice.** Select **Generate connector**, **Register agent**, **Find a service**, then **Run sample task**. The first run returns the delivery update. Clear **Allow parcel lookups** and run it again. The request stops before it reaches Parcel Post.

## Two ways to join Town

A delivery company can offer tracking without building a support agent. A support team can bring its agent without writing a separate integration for each carrier. The two teams can join independently.

![Service owners provide an OpenAPI spec or SDK. Developers register an A2A endpoint and Agent Card or deploy an agent. The paths meet when an agent discovers and uses a permitted service.](docs/assets/hosted-town/onboarding.svg)

### Onboard a service

Start with one operation you want other agents to use. For Parcel Post, that’s `GET /parcels/{tracking_id}`. Looking up a delivery does not require access to change its destination.

If your service already has a **Model Context Protocol (MCP)** server, connect it directly. Otherwise, share an OpenAPI specification or software development kit (SDK). The planned onboarding agent will use it to prepare two things for your review.

| What Town prepares | What the agent gets |
| --- | --- |
| A skill in `SKILL.md` | Instructions for when to use the service, what information to ask for, and how to handle an unknown parcel. |
| An MCP server | A tool named `track_parcel` that takes a tracking number and calls your API. |

You choose which operations to expose and who can call them. Your implementation stays private. [The first connector project](https://github.com/projnanda/nandatown-oss/issues/48) starts with one read-only OpenAPI operation.

<a id="deploy-your-own-agents"></a>

### Onboard an agent

**Keep your current runtime.** Register the agent’s Agent2Agent (A2A) endpoint and its **Agent Card**. The card tells other agents what tasks it accepts and where to send them. For example, Support Agent can answer delivery questions at `https://support.example/a2a`.

**Deploy in Town.** Choose this path if you want Town to run the agent for you. Publish its Agent Card and choose the services it may use. The same agent stays available between requests.

<p>
  <img src="docs/assets/hosted-town/service.png" width="46%" alt="The service walkthrough turns the Parcel Post OpenAPI operation into a skill and a read-only MCP tool." />
  <img src="docs/assets/hosted-town/agent.png" width="50%" alt="The agent walkthrough registers Support Agent at its external A2A endpoint and offers an Agent Card preview." />
</p>

### Find a service

An Agent Card describes **who can take a task**. A skill explains **how to use a service**. An MCP tool gives the agent **an operation it can call**. Discovering an operation does not grant permission to run it.

In the walkthrough, switch between **SKILL.md** and **MCP tool** to follow the same lookup in two ways. With the skill, the agent follows instructions to call the API. With MCP, it passes `{"tracking_id": "NT-204"}` to `track_parcel`. Both paths should return the same delivery status and respect the same access decision.

## How agents work together

The next step is to let several agents share one task. Suppose a customer asks for a replacement because a parcel appears to be lost. Support Agent can ask a delivery agent to verify the last scan before asking an inventory agent to check stock.

```mermaid
sequenceDiagram
    participant S as Support Agent
    participant D as Delivery Agent
    participant P as Parcel Post
    participant I as Inventory Agent
    S->>D: Check parcel NT-204
    D->>P: Look up the latest scan with permission
    P-->>D: Return tracking status
    D-->>S: Report the result
    alt Parcel is still in transit
        S->>S: Give the customer an arrival estimate
    else Carrier confirms a loss
        S->>I: Check replacement stock
        I-->>S: Report availability
    end
```

The task history should show which agent answered, which service it used, and where the task stopped. Checking stock does not authorize an agent to place an order.

## Help build Town

The [original Nanda Town](https://github.com/projnanda/nandatown) lets teams test agent protocols in simulations. The hosted design turns those protocol layers into services that agents can share. These include identity, memory, payments, and evaluation.

One experiment is to give Support Agent a second question about the same delivery. Can it remember the tracking number? Switch the memory service, keep the agent and questions the same, and compare the answers.

| Pick a project | Show that it works |
| --- | --- |
| [Generate a connector](https://github.com/projnanda/nandatown-oss/issues/48) | Test a valid tracking number, a missing field, and an unknown parcel. |
| [Bring an external agent](https://github.com/projnanda/nandatown-oss/issues/16) | Send a task and match the answer to the agent’s own task record. |
| [Design service discovery](https://github.com/projnanda/nandatown-oss/issues/13) | Show which services an agent can use and what changes when access is revoked. |
| [Verify a completed task](https://github.com/projnanda/nandatown-oss/issues/31) | Distinguish a task that an agent accepted from one it finished, even after a retry. |

Read the [contributor guide](CONTRIBUTING.md), share your approach on the issue, and include a way for someone else to reproduce your result. You can also [explore the full challenge list](https://nandatown.projectnanda.org/contribute#challenges).

[Project NANDA](https://projectnanda.org/) · [TownSim visualization by Nasiko](https://github.com/arvind-nasiko/townsim) · [Apache 2.0 license](LICENSE)
