## I. INTRODUCTION

Status: draft 2 (pre-results; citations added 2026-12-24). Citations use the keys of `paper/references.bib`.

Smart city infrastructures increasingly depend on interconnected digital services to manage urban transportation, energy distribution, municipal utilities, and public safety operations [@cui2018smartcity]. The integration of financial platforms with these services enables residents and commercial entities to perform transactions that directly initiate physical operations. For example, a successful payment may authorize access to an electric vehicle charging station or open a public transportation gate; the security of such charging infrastructure is itself an active research topic [@garofalaki2022ocpp].

Although such integration improves operational efficiency, it also introduces security challenges arising from the connection between IT and OT environments. Public-facing financial applications are exposed to a wider range of threats than restricted industrial control networks, while OT systems place stricter demands on availability and timing than conventional IT systems [@stouffer2023ot]. A compromised payment interface, an untrusted cryptocurrency component, or an improperly authorized command may therefore affect not only financial information but also the availability and integrity of physical city infrastructure.

Conventional application-level security mechanisms alone may be insufficient to address these challenges. Authentication and authorization must be supported by network segmentation, transport-layer protection, resource isolation, and secure communication protocols, in line with zero-trust principles that grant no implicit trust on the basis of network location [@rose2020zta]. Furthermore, protective mechanisms must be designed carefully to avoid introducing excessive latency into time-sensitive operations. Critical services, particularly emergency dispatch and infrastructure telemetry, must remain available even when public-facing services experience abnormal traffic conditions such as flooding attacks [@zargar2013ddos].

This study addresses these challenges through the design of a secure network bridge between DigiBank and the SmartCity CityController. The proposed architecture separates banking, cryptocurrency processing, city operations, emergency services, and monitoring into independent processes and network security zones. Communication across these zones is governed by explicit access control policies, cryptographic authentication, and traffic prioritization mechanisms.

The main objective of this research is to investigate whether a compartmentalized IT/OT architecture can provide effective security controls while maintaining acceptable performance and critical service availability. A Java-based prototype, supported by network simulation and controlled experimental testing, is proposed to evaluate the feasibility of this approach.

The principal contributions of this study are:

1. A segmented network architecture applying zero-trust principles to a smart city digital banking environment.
2. A modular Java client-server design incorporating security-oriented software design patterns.
3. A cryptographically authenticated command verification mechanism with replay protection and scoped authorization.
4. An experimental methodology for evaluating network isolation, protocol security, actuation latency, and critical service availability.
5. A comparative analysis of security and performance trade-offs associated with cryptographic authentication and network traffic management.
