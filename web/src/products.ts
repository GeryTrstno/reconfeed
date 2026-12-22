// From the name people and scanners use ("Apache httpd", "IIS", "vCenter") to the product names of the exploit
// knowledge base ("http server|apache"). The knowledge base names come from CPE and CVE records, normalised by
// fetcher/reconfeed/affected.py. Pure functions; the product list itself comes from /api/kb/products.

export type ProductKey = readonly [product: string, vendor: string];
export type ProductRow = readonly [product: string, vendor: string, cves: number];

export interface ProductIndex {
  rows: readonly ProductRow[];
  byProduct: Map<string, ProductRow[]>;
  vendors: Set<string>;
}

export function buildIndex(rows: readonly ProductRow[]): ProductIndex {
  const byProduct = new Map<string, ProductRow[]>();
  const vendors = new Set<string>();
  for (const r of rows) {
    const list = byProduct.get(r[0]);
    if (list) list.push(r);
    else byProduct.set(r[0], [r]);
    if (r[1]) vendors.add(r[1]);
  }
  return { rows, byProduct, vendors };
}

/** Same rule as affected.key(): lowercase, separators collapsed to one space. */
export const normalize = (name: string): string =>
  name.toLowerCase().replace(/[^0-9a-z+#.]+/g, " ").replace(/^[ .]+|[ .]+$/g, "").slice(0, 80).trim();

/** Everyday names -> knowledge base names. `~` marks a component that usually comes with the product but has its own
 *  version numbers (Ignition in Laravel), so it can only be flagged for a manual check. An empty target means "known,
 *  and deliberately not matched": the only product with that name is something else. */
const ALIASES: readonly (readonly [names: string, targets: string])[] = [
  ["apache;apache2;httpd;apache httpd;apache http server;apache web server;apache2 httpd;apache server;http server", "http server|apache"],
  ["tomcat;apache tomcat;apache tomcat coyote jsp engine;tomcat coyote jsp engine;coyote", "tomcat|apache"],
  ["apache jserv;ajp13;apache jserv ajp", "tomcat|apache"],
  ["struts;struts2;apache struts;apache struts2;struts 2", "struts|apache"],
  ["log4j;log4j2;apache log4j;apache log4j2;log4j core", "log4j|apache"],
  ["activemq;apache activemq;activemq classic;activemq openwire transport", "activemq|apache;activemq broker|apache"],
  ["nginx;nginx plus;nginx open source;openresty web app server", "nginx|f5;nginx open source|f5;nginx plus|f5;nginx|nginx"],
  ["iis;microsoft iis;microsoft iis httpd;iis httpd;internet information services;internet information server;microsoft httpapi httpd",
    "internet information services|microsoft;internet information server|microsoft"],
  ["openssh;openbsd openssh;sshd", "openssh|openbsd"],
  ["mysql;mysql server;mysql community server;oracle mysql", "mysql|oracle;mysql server|oracle;mysql|mysql"],
  ["mariadb;mariadb server", "mariadb|mariadb"],
  ["postgresql;postgres;postgresql db;postgre;pgsql", "postgresql|postgresql;postgresql|"],
  ["mongodb;mongo;mongod;mongodb server", "mongodb|mongodb"],
  ["redis;redis server;redis key value store", "redis|redis;redis|redislabs"],
  ["elasticsearch;elastic;elasticsearch rest api;elastic elasticsearch", "elasticsearch|elastic;elasticsearch|elasticsearch"],
  ["node;node.js;nodejs;node js", "node.js|nodejs;nodejs|nodejs;node.js|joyent"],
  ["next;next.js;nextjs", "next.js|vercel;next.js|zeit"],
  ["react;react.js;reactjs;react server components", "react|facebook;react|react"],
  ["laravel;laravel framework;framework laravel", "framework|laravel;laravel|laravel;~ignition|facade;~livewire|laravel"],
  ["rails;ruby on rails;ror", "rails|rubyonrails;rails|rails;ruby on rails|rubyonrails"],
  ["spring;spring framework;spring mvc;springframework", "spring framework|vmware"],
  ["spring boot;springboot", "spring boot|vmware;~spring framework|vmware"],
  ["express;express.js;expressjs;node.js express framework;node.js express;node.js express middleware", ""],
  ["drupal;drupal core", "drupal|drupal"],
  ["joomla;joomla!", "joomla|joomla"],
  ["wordpress;wp;wordpress core", "wordpress|wordpress"],
  ["magento;magento 2;magento open source;adobe commerce;magento commerce", "magento|adobe;commerce|adobe;magento|magento"],
  ["roundcube;roundcube webmail;roundcubemail", "webmail|roundcube;roundcube webmail|roundcube"],
  ["zimbra;zimbra collaboration;zimbra collaboration suite;zcs",
    "zimbra collaboration suite|synacor;collaboration suite|zimbra;collaboration|zimbra;zimbra|zimbra"],
  ["exchange;exchange server;microsoft exchange;microsoft exchange server;ms exchange;outlook web app;owa", "exchange server|microsoft"],
  ["exchange se;exchange server se;microsoft exchange server subscription edition", "exchange server subscription edition|microsoft;exchange server|microsoft"],
  ["sharepoint;sharepoint server;microsoft sharepoint;microsoft sharepoint server",
    "sharepoint server|microsoft;sharepoint enterprise server|microsoft;sharepoint foundation|microsoft"],
  ["citrix adc;netscaler;netscaler adc;citrix netscaler;citrix netscaler adc;netscaler gateway;citrix gateway;citrix adc and gateway;adc",
    "netscaler application delivery controller|citrix;netscaler gateway|citrix;adc|citrix netscaler;application delivery controller firmware|citrix"],
  ["fortigate;fortinet fortigate;fortios;fortinet fortios;forti os;fortios ssl vpn", "fortios|fortinet"],
  ["palo alto;palo alto pan os;pan os;panos;globalprotect;palo alto globalprotect;global protect;palo alto networks pan os", "pan os|paloaltonetworks"],
  ["ivanti connect secure;pulse secure;pulse connect secure;connect secure;ics;juniper pulse connect secure",
    "connect secure|ivanti;policy secure|ivanti"],
  ["ivanti epmm;epmm;mobileiron;mobileiron core;endpoint manager mobile", "endpoint manager mobile|ivanti"],
  ["ivanti epm;epm;ivanti endpoint manager;landesk", "endpoint manager|ivanti"],
  ["big ip;f5 big ip;f5;bigip;f5 bigip;big ip load balancer;f5 big ip load balancer httpd",
    "big ip local traffic manager|f5;big ip access policy manager|f5;big ip application security manager|f5;big ip advanced web application firewall|f5;big ip domain name system|f5;big ip|f5"],
  ["sonicwall;sonicos;sonicwall firewall;sonicwall sonicos", "sonicos|sonicwall"],
  ["sonicwall sma;sma100;sma 100;sma1000;sonicwall sma100",
    "sma 210 firmware|sonicwall;sma 410 firmware|sonicwall;sma 500v firmware|sonicwall;sma6210 firmware|sonicwall;sma7210 firmware|sonicwall;sma8200v|sonicwall"],
  ["junos;junos os;juniper junos;juniper;juniper srx;srx", "junos|juniper"],
  ["cisco asa;asa;adaptive security appliance;cisco adaptive security appliance", "adaptive security appliance software|cisco"],
  ["cisco ftd;ftd;firepower;firepower threat defense;cisco firepower", "firepower threat defense|cisco"],
  ["cisco ios xe;ios xe", "ios xe|cisco"],
  ["cisco ios;cisco router", "ios|cisco"],
  ["cisco nx os;nx os;cisco nexus", "nx os|cisco"],
  ["cucm;cisco cucm;cisco unified communications manager;cisco callmanager", "unified communications manager|cisco"],
  ["watchguard;watchguard firebox;firebox;fireware", "fireware|watchguard"],
  ["vcenter;vcenter server;vmware vcenter;vmware vcenter server;vcsa;vsphere;vmware vsphere", "vcenter server|vmware;vcenter|vmware"],
  ["esxi;vmware esxi;vmware esxi soap api;esx", "esxi|vmware"],
  ["weblogic;weblogic server;oracle weblogic;oracle weblogic server;oracle weblogic admin httpd", "weblogic server|oracle"],
  ["websphere;ibm websphere;websphere application server;was", "websphere application server|ibm;websphere application server liberty|ibm"],
  ["jboss;jboss eap;red hat jboss;jboss enterprise application platform", "jboss enterprise application platform|redhat;~undertow|redhat"],
  ["wildfly;wildfly application server", "wildfly|;jboss wildfly application server|redhat;wildfly core|redhat;~undertow|redhat"],
  ["keycloak;red hat sso;rhsso", "keycloak|redhat;keycloak|;build of keycloak|redhat"],
  ["coldfusion;adobe coldfusion;cfm", "coldfusion|adobe"],
  ["sap;sap netweaver;netweaver;sap netweaver as java", "netweaver|sap;netweaver application server java|sap;netweaver application server abap|sap"],
  ["cpanel;whm;cpanel whm", "cpanel|webpros;cpanel|cpanel;whm|cpanel"],
  ["nagios;nagios core", "nagios|nagios;nagios core|nagios;nagios core|nagios enterprises"],
  ["nagios xi", "nagios xi|nagios;nagios xi|nagios enterprises"],
  ["teamcity;jetbrains teamcity", "teamcity|jetbrains"],
  ["jenkins;jenkins ci;jenkins httpd", "jenkins|jenkins"],
  ["gitlab;gitlab ce;gitlab ee;gitlab community edition;gitlab enterprise edition", "gitlab|gitlab"],
  ["confluence;atlassian confluence;confluence server;confluence data center", "confluence server|atlassian;confluence data center|atlassian;confluence|atlassian"],
  ["jira;atlassian jira;jira server;jira software;jira data center;jira core",
    "jira server|atlassian;jira data center|atlassian;jira|atlassian;jira software data center|atlassian"],
  ["jira service desk;jira service management;jsm", "jira service management|atlassian;jira service desk|atlassian"],
  ["bitbucket;atlassian bitbucket;bitbucket server", "bitbucket|atlassian;bitbucket server|atlassian;bitbucket data center|atlassian"],
  ["nexus;nexus 3;nexus repository;sonatype nexus;nexus repository manager;sonatype nexus repository;sonatype nexus repository manager", "nexus repository manager 3|sonatype;nexus repository manager|sonatype;nexus|sonatype"],
  ["mikrotik;routeros;mikrotik routeros;mikrotik router", "routeros|mikrotik"],
  ["synology;synology dsm;dsm;diskstation manager;synology diskstation", "diskstation manager|synology"],
  ["qnap;qnap qts;qts", "qts|qnap;quts hero|qnap"],
  ["moveit;moveit transfer;progress moveit;ipswitch moveit", "moveit transfer|progress;moveit transfer|ipswitch"],
  ["ws ftp;ws ftp server;progress ws ftp", "ws ftp server|progress;ws ftp server|ipswitch"],
  ["telerik;telerik ui;telerik ui for asp.net ajax", "telerik ui for asp.net ajax|progress;ui for asp.net ajax|telerik"],
  ["goanywhere;goanywhere mft;fortra goanywhere", "goanywhere managed file transfer|fortra"],
  ["screenconnect;connectwise screenconnect;connectwise control", "screenconnect|connectwise;control|connectwise"],
  ["papercut;papercut ng;papercut mf", "papercut ng|papercut;papercut mf|papercut"],
  ["serv u;solarwinds serv u;serv u ftpd", "serv u|solarwinds;serv u file server|solarwinds"],
  ["web help desk;solarwinds whd;whd", "web help desk|solarwinds"],
  ["orion;solarwinds orion;solarwinds", "orion platform|solarwinds;solarwinds platform|solarwinds;orion network performance monitor|solarwinds"],
  ["veeam;veeam backup;veeam backup & replication;veeam backup and replication;vbr", "veeam backup replication|veeam"],
  ["vsftpd", "vsftpd|vsftpd project;vsftpd|vsftpd"],
  ["pure ftpd;pureftpd", "pure ftpd|pureftpd;pureftpd|pureftpd"],
  ["samba;samba smbd;smbd", "samba|samba"],
  ["bind;isc bind;named;bind9", "bind|isc"],
  ["dnsmasq", "dnsmasq|thekelleys;dnsmasq|dnsmasq"],
  ["exim;exim4;exim smtpd", "exim|exim"],
  ["squid;squid http proxy;squid proxy", "squid|squid cache"],
  ["litespeed;litespeed httpd;openlitespeed;litespeed web server", "litespeed web server|litespeedtech;openlitespeed|litespeedtech"],
  ["memcached", "memcached|memcached"],
  ["rabbitmq;rabbitmq management", "rabbitmq server|broadcom;rabbitmq|vmware;rabbitmq|pivotal software"],
  ["django;python django", "django|djangoproject"],
  ["werkzeug;werkzeug httpd", "werkzeug|palletsprojects"],
  ["flask", "~werkzeug|palletsprojects"],
  ["python;cpython", "python|python;cpython|python"],
  ["ruby", "ruby|ruby lang"],
  ["go;golang", "go|golang"],
  ["java;openjdk;jdk;jre;oracle java;java se", "jdk|oracle;jre|oracle;openjdk|oracle"],
  ["asp.net core;.net core;dotnet;kestrel;microsoft kestrel httpd", "asp.net core|microsoft"],
  ["linux;linux kernel;kernel", "linux kernel|linux"],
  ["openssl", "openssl|openssl"],
  ["phpmyadmin", "phpmyadmin|phpmyadmin"],
  ["webmin;webmin httpd;miniserv;miniserv webmin httpd", "webmin|webmin"],
  ["kubernetes;k8s", "kubernetes|kubernetes;~ingress nginx|kubernetes"],
  ["ingress nginx;nginx ingress controller;nginx ingress", "ingress nginx|kubernetes"],
  ["docker;docker engine;moby", "docker|docker;engine|docker;moby|mobyproject"],
  ["proxmox;proxmox ve;proxmox virtual environment", "virtual environment|proxmox;proxmox virtual environment|proxmox server solutions;pve manager|proxmox"],
  ["liferay;liferay portal;liferay dxp", "liferay portal|liferay;digital experience platform|liferay"],
  ["dotnetnuke;dnn;dnn platform", "dotnetnuke|dnnsoftware;dnn|dnnsoftware"],
  ["craft;craft cms;craftcms", "craft cms|craftcms;craftcms|craftcms"],
  ["sitecore;sitecore xp", "experience platform|sitecore;experience manager|sitecore"],
  ["symfony", "symfony|symfony;symfony|sensiolabs"],
  ["odoo", "odoo|odoo"],
  ["dolibarr", "dolibarr erp crm|dolibarr;dolibarr|dolibarr;erp crm|dolibarr"],
  ["vtiger", "vtiger crm|vtiger;crm|vtiger"],
  ["asterisk", "asterisk|asterisk;asterisk|digium;asterisk|sangoma"],
  ["freepbx", "freepbx|sangoma;freepbx|freepbx"],
  ["oracle database;oracle db;oracle tns listener", "database server|oracle;database|oracle"],
  ["oracle ebs;oracle e business suite;e business suite", "e business suite|oracle"],
  ["peoplesoft", "peoplesoft enterprise peopletools|oracle"],
  ["glassfish;oracle glassfish", "glassfish server|oracle"],
  ["manageengine servicedesk plus;servicedesk plus", "manageengine servicedesk plus|zohocorp"],
  ["adselfservice plus;manageengine adselfservice plus", "manageengine adselfservice plus|zohocorp"],
  ["apex one;trend micro apex one", "apex one|trendmicro"],
  ["cisco unified cm", "unified communications manager|cisco"],
  ["checkpoint;check point;gaia", "gaia os|checkpoint;quantum security gateway firmware|checkpoint"],
  ["office;microsoft office;ms office", "office|microsoft;365 apps|microsoft"],
  ["mod jk;tomcat connectors", "tomcat jk connector|apache;tomcat jk web server connector|apache"],
  ["bootstrap;jquery ui;jquery migrate", ""],
  ["forticlient ems;forticlientems;forticlient enterprise management server", "forticlient enterprise management server|fortinet;forticlientems|fortinet"],
  ["barracuda esg;barracuda email security gateway;email security gateway", "email security gateway 900 firmware|barracuda;email security gateway 300 firmware|barracuda"],
  ["elementor;elementor website builder;elementor page builder", "website builder|elementor"],
  ["elementor pro", "pro|elementor"],
  ["wp file manager;file manager plugin", "file manager|filemanagerpro;file manager|"],
  ["wp automatic;automatic", "automatic|wp automatic;automatic|"],
  ["splunk;splunkd;splunk enterprise", "splunk|splunk;splunk enterprise|splunk"],
  ["prtg;prtg network monitor;paessler prtg", "prtg network monitor|paessler"],
  ["nextcloud", "nextcloud server|nextcloud"],
  ["kentico;kentico xperience", "xperience|kentico;kentico cms|kentico"],
  ["modx;modx revolution", "modx revolution|modx;revolution|modx"],
  ["opennms", "horizon|opennms;meridian|opennms"],
  ["hestiacp;hestia;hestia control panel", "control panel|hestiacp"],
  ["nopcommerce", "store|nopcommerce"],
  ["plesk;plesk panel", "parallels plesk panel|parallels"],
  ["powerdns", "authoritative server|powerdns;recursor|powerdns"],
  ["jitsi;jitsi meet", "meet|jitsi"],
  ["vlc", "vlc media player|videolan"],
  ["keystonejs", "keystone|keystonejs"],
  ["hasura", "graphql engine|hasura"],
  ["apache james", "james server|apache"],
  ["kerio control", "kerio control|gfi;control|kerio"],
  ["arrayos;array networks;array ag", "arrayos ag|arraynetworks"],
  ["wso2;wso2 api manager", "api manager|wso2"],
  ["jackson", "jackson databind|fasterxml"],
  // Distributions fix bugs per package; their release number says nothing about a single CVE.
  ["ubuntu;ubuntu linux;debian;debian linux;centos;rhel;red hat enterprise linux;enterprise linux;rocky linux;almalinux;alma linux;fedora;alpine;alpine linux;amazon linux;opensuse;suse;kali;kali linux;oracle linux", ""],
];

const ALIAS = new Map<string, readonly { key: ProductKey; related: boolean }[]>();
for (const [names, targets] of ALIASES) {
  const keys = targets
    .split(";")
    .filter(Boolean)
    .map((t) => ({ key: t.replace(/^~/, "").split("|") as unknown as ProductKey, related: t.startsWith("~") }));
  for (const name of names.split(";")) ALIAS.set(normalize(name), keys);
}

/** A name that ends in a digit on purpose: "log4j2", "apache2", "k8s". */
export const isAlias = (name: string): boolean => ALIAS.has(normalize(name));

/** Vendor names that differ from the ones in the knowledge base. */
const VENDOR_ALIAS: Record<string, string> = {
  "palo alto networks": "paloaltonetworks", "palo alto": "paloaltonetworks", "red hat": "redhat", "zoho": "zohocorp",
  manageengine: "zohocorp", "check point": "checkpoint", "trend micro": "trendmicro", ms: "microsoft", "d link": "dlink",
};
/** Words that say nothing about which product it is, on their own. */
const GENERIC = new Set(
  ("server client gateway manager core api backup one connect flow framework commerce cloud http https ssh ftp smtp web app " +
    "application platform portal agent console engine service proxy database mail mail server web server firewall router " +
    "switch access point vpn storage monitor dashboard admin login security library plugin theme cms erp crm forum blog " +
    "os windows system express remote access office 365 suite desktop mobile edge home hub studio data center").split(" "),
);
/** Left off one by one from the end of a name nobody knows: "GitLab Community Edition" -> "GitLab". */
const TRAILING = new Set(
  ("server httpd http https smtpd imapd pop3d ftpd sshd daemon service admin web webapp community enterprise edition ce ee " +
    "standard datacenter professional pro ultimate premium starter database db cms framework appliance software firmware core " +
    "platform container docker image cluster node instance panel portal console api rest ui application app version versi " +
    "running detected self hosted hosted on premise onpremise config firewall router telnetd test bandwidth vm vm64 " +
    "middleware rest api").split(" "),
);

export interface Resolved {
  keys: ProductKey[];
  /** Products that come with it but are versioned separately. */
  related: ProductKey[];
  /** Null when the version turned out to be part of the product name ("Windows Server 2019"). */
  version: string | null;
  /** The version in the vendor's other notation, for products that have two. */
  alt?: string;
}

/** Exchange: OWA and SMTP show the build, CVE records name the cumulative update, newer ones the build again. */
const EXCHANGE: readonly (readonly [year: string, cu: number, build: string])[] = [
  ...["15.2.221", "15.2.330", "15.2.397", "15.2.464", "15.2.529", "15.2.595", "15.2.659", "15.2.721", "15.2.792", "15.2.858",
    "15.2.922", "15.2.986", "15.2.1118", "15.2.1258", "15.2.1544", "15.2.1748"].map((b, cu) => ["2019", cu, b] as const),
  ...["15.1.225", "15.1.396", "15.1.466", "15.1.544", "15.1.669", "15.1.845", "15.1.1034", "15.1.1261", "15.1.1415", "15.1.1466",
    "15.1.1531", "15.1.1591", "15.1.1713", "15.1.1779", "15.1.1847", "15.1.1913", "15.1.1979", "15.1.2044", "15.1.2106", "15.1.2176",
    "15.1.2242", "15.1.2308", "15.1.2375", "15.1.2507"].map((b, cu) => ["2016", cu, b] as const),
  ["2013", 21, "15.0.1395"], ["2013", 22, "15.0.1473"], ["2013", 23, "15.0.1497"],
];

function exchange(version: string | null): Pick<Resolved, "version" | "alt"> {
  const v = version?.toLowerCase() ?? "";
  const numbers = v.split(".").map(Number);
  if (numbers[0] === 15 && numbers.length > 1) {
    const row = EXCHANGE.find((r) => r[2] === numbers.slice(0, 3).join("."));
    const year = { 0: "2013", 1: "2016", 2: "2019" }[numbers[1]];
    const name = row ? (row[1] ? `${row[0]} cumulative update ${row[1]}` : row[0]) : year;
    return { version: name ?? version, alt: numbers.join(".") };
  }
  const m = /^(20\d\d)(?: cumulative update (\d+))?$/.exec(v);
  const row = m?.[2] && EXCHANGE.find((r) => r[0] === m[1] && r[1] === Number(m[2]));
  return { version, ...(row ? { alt: row[2] } : m && { 2013: "15.0", 2016: "15.1", 2019: "15.2" }[m[1]] ? { alt: { 2013: "15.0", 2016: "15.1", 2019: "15.2" }[m[1]] } : {}) };
}

function windows(name: string, version: string | null, index: ProductIndex): Resolved | null {
  const text = `${name} ${version ?? ""}`;
  const build = /\b(1[0-9]{4}|2[0-9]{4}|7601|7600|9600|9200)\b/.exec(text)?.[1];
  const full = /\b(10\.0\.\d{5}(?:\.\d+)?)\b/.exec(text)?.[1];
  const server = /\b(20(?:03|08|12|16|19|22|25))\b/.exec(text)?.[1];
  let product: string | null = null;
  if (server && (/\bserver\b/.test(text) || Number(server) >= 2003)) {
    product = server === "2022" && /23h2/.test(text) ? "windows server 2022 23h2" : `windows server ${server}`;
  } else {
    const client = /\bwindows (?:nt )?(xp|vista|7|8\.1|8|10|11)\b/.exec(text)?.[1];
    if (client) {
      const release = /\b(1507|1511|1607|1703|1709|1803|1809|1903|1909|2004|20h2|2[1-6]h[12])\b/.exec(text)?.[1];
      product = release && index.byProduct.has(`windows ${client} ${release}`) ? `windows ${client} ${release}` : `windows ${client}`;
    }
  }
  if (!product || !index.byProduct.has(product)) return null;
  const sp = /\b(?:sp|service pack) ?(\d)\b/.exec(text)?.[1];
  const branch = [/\br2\b/.test(text) ? "r2" : "", sp ? `sp${sp}` : ""].filter(Boolean).join(" ");
  return {
    keys: [[product, "microsoft"], ...(product === "windows server 2003" ? [["windows 2003 server", "microsoft"] as const] : [])],
    related: [],
    version: full ?? (build && Number(build) > 10000 ? `10.0.${build}` : branch || null),
  };
}

/** All products of the knowledge base this name stands for, or null when it is unknown. An empty `keys` with a known
 *  name means the product is recognised but the knowledge base has nothing on it. */
export function resolveProduct(name: string, version: string | null, index: ProductIndex, hint?: ProductKey): Resolved | null {
  const has = ([p, v]: ProductKey) => index.byProduct.get(p)?.some((r) => r[1] === v) ?? false;
  const exact = (p: string, vendor?: string): ProductKey[] =>
    (index.byProduct.get(p) ?? []).filter((r) => vendor == null || r[1] === vendor).map((r) => [r[0], r[1]]);
  const n = normalize(name);
  if (!n) return null;
  const found = (keys: ProductKey[], related: ProductKey[] = [], ver = version): Resolved => ({ keys, related, version: ver });

  if (/\bwindows\b/.test(n)) {
    const w = windows(n, version, index);
    if (w) return w;
    if (/^(?:microsoft )?windows(?: server)?$/.test(n)) return null;
  }
  if (/\bsql server\b/.test(n) || n === "mssql") {
    const year = /\b(20\d\d)\b/.exec(`${n} ${version ?? ""}`)?.[1];
    const build = version && !/^20\d\d/.test(version) ? version : null;
    const byBuild: Record<string, string> = { "13": "2016", "14": "2017", "15": "2019", "16": "2022", "17": "2025" };
    const y = year ?? (build ? byBuild[build.split(".")[0]] : undefined);
    const keys = y ? exact(`sql server ${y}`, "microsoft") : [];
    return keys.length ? found(keys, [], build) : found(exact("sql server", "microsoft"));
  }

  // "iOS 17" is a phone, "IOS 15.2" a router; everything else ignores case.
  if (/^(?:apple )?(?:iOS|iPadOS)$/.test(name.trim())) return found((["iphone os", "ipados"] as const).flatMap((p) => exact(p, "apple")));

  const split = (as: readonly { key: ProductKey; related: boolean }[], ver = version): Resolved => {
    const known = as.filter((a) => has(a.key));
    return found(known.filter((a) => !a.related).map((a) => a.key), known.filter((a) => a.related).map((a) => a.key), ver);
  };
  /** Hardware is filed by firmware: "R7000" is "r7000 firmware". */
  const named = (p: string, vendor?: string) => {
    const keys = exact(p, vendor);
    return keys.length ? keys : exact(`${p} firmware`, vendor);
  };
  /** "Atlassian Bamboo", "VMware Aria Operations", "TP-Link Archer AX21": a vendor in front of the product. */
  const withVendor = (candidate: string, family: boolean): ProductKey[] => {
    const parts = candidate.split(" ");
    for (let i = Math.min(parts.length - 1, 3); i > 0; i--) {
      const front = parts.slice(0, i).join(" ");
      const vendor = VENDOR_ALIAS[front] ?? (index.vendors.has(front) ? front : null);
      if (!vendor) continue;
      const rest = parts.slice(i).join(" ");
      const keys = named(rest, vendor);
      if (keys.length) return keys;
      const viaAlias = ALIAS.get(rest)?.filter((a) => a.key[1] === vendor && has(a.key)).map((a) => a.key);
      if (viaAlias?.length) return viaAlias;
      // "Zyxel USG FLEX": a model range, filed per model with much the same CVEs.
      if (family && rest.length > 2) {
        const models = index.rows.filter((r) => r[1] === vendor && r[0].startsWith(rest) && r[0].endsWith(" firmware"));
        if (models.length) return models.slice(0, 8).map((r) => [r[0], r[1]]);
      }
    }
    return [];
  };

  // The number can belong to the name: "TYPO3", "Axis2", "Contact Form 7", "Visual Studio 2022", "DIR-815", "Archer AX21".
  if (version) {
    const [head, ...tail] = version.toLowerCase().split(" ");
    if (/^\d+[a-z]*$/.test(head)) {
      for (const candidate of [`${n}${head}`, `${n} ${head}`]) {
        const keys = [...named(candidate), ...withVendor(candidate, false)];
        if (keys.length) return found(keys, [], tail.join(" ") || null);
      }
    }
  }

  const words = n.split(" ");
  let dropped = false; // a number was left off: only a name we know for sure may match after that
  for (let candidate = n; ; ) {
    const alias = ALIAS.get(candidate);
    if (alias) {
      if (/exchange|outlook web app|owa/.test(candidate)) {
        const v = exchange(version ?? /\b(20\d\d)\b/.exec(n)?.[1] ?? null);
        const se = Number(v.alt?.split(".")[2]) >= 2562; // Subscription Edition is numbered on from Exchange 2019
        return { ...split((se && ALIAS.get("exchange se")) || alias), ...v };
      }
      // The connector's version (1.1), not Tomcat's.
      return split(alias, /coyote|jserv|ajp13/.test(candidate) ? null : version);
    }
    if (!dropped) {
      const vendor = hint && index.byProduct.get(candidate)?.some((r) => r[1] === hint[1]) ? hint[1] : undefined;
      if (vendor || !GENERIC.has(candidate)) {
        const keys = named(candidate, vendor);
        if (keys.length) return found(keys);
      }
      const keys = withVendor(candidate, candidate === n);
      if (keys.length) return found(keys);
    }
    const last = words[words.length - 1];
    if (words.length < 2 || !(TRAILING.has(last) || /^\d+[a-z]?$/.test(last))) break;
    dropped ||= /^\d/.test(last);
    words.pop();
    candidate = words.join(" ");
  }
  if (hint && has(hint)) return found([hint]);
  return null;
}

/** Products whose name contains every word of the text, biggest first: "did you mean" and the product picker. */
export function searchProducts(text: string, index: ProductIndex, limit = 8): ProductRow[] {
  const words = normalize(text).split(" ").filter((w) => w.length > 1 && !/^\d/.test(w));
  if (!words.length) return [];
  const out: ProductRow[] = [];
  for (const r of index.rows) {
    const hay = ` ${r[0]} ${r[1]} `;
    if (words.every((w) => hay.includes(` ${w}`))) {
      out.push(r);
      if (out.length >= limit) break;
    }
  }
  return out;
}

/** Words that are not simply capitalised. The knowledge base only has them in lowercase. */
const CASING = new Map(
  ("HTTP SQL PHP API SDK CMS CRM ERP LMS AI IP OS VPN SSL TLS SSH FTP DNS NAT DDoS WAF GPU CPU IoT PDF XML AIX DB2 JDK JRE NAS NVR DVR DSL LTE WiFi MFP UI ABB IBM HP HPE SAP GLPI MISP " +
    "iOS iPadOS macOS tvOS watchOS visionOS iPhone iCloud iTunes FortiOS FortiGate FortiManager FortiAnalyzer FortiWeb FortiMail FortiClient FortiProxy FortiSandbox FortiSIEM SonicOS " +
    "PAN-OS NetScaler BIG-IP F5 OpenSSH OpenSSL OpenVPN OpenBSD FreeBSD NetBSD MySQL MariaDB PostgreSQL MongoDB SQLite WordPress WooCommerce phpMyAdmin phpMyFAQ phpBB MyBB " +
    "jQuery JavaScript TypeScript GitLab GitHub VMware vCenter ESXi vSphere QNAP QTS QuTS D-Link TP-Link TOTOLINK NETGEAR ASUS ASUSWRT Red_Hat JBoss WebLogic WebSphere WebCenter " +
    "ColdFusion SharePoint PowerShell PowerPoint OneDrive OneNote TeamCity JetBrains SolarWinds ConnectWise ScreenConnect ManageEngine PaperCut MOVEit WatchGuard ImageMagick ThinkPHP " +
    "cPanel OpenShift OpenStack openSUSE SUSE CentOS vBulletin TYPO3 XWiki MediaWiki DokuWiki OFBiz ActiveMQ RocketMQ RabbitMQ CouchDB GeoServer MinIO n8n vLLM LangChain NVIDIA AMD Node.js " +
    "Next.js Vue.js cURL libcurl GNU KDE GNOME CKEditor TinyMCE OpenEMR ERPNext DNN UniFi EdgeOS RouterOS MikroTik HAProxy ISC NTP SMB RDP IIS RT XP WLAN USG ISE ASA NX-OS IOS-XE eMerge")
    .split(" ").map((w) => [w.toLowerCase().replace("-", " ").replace("_", ""), w.replace("_", " ")]),
);

/** "http server" by "apache" -> "Apache HTTP Server", for the screen. */
export function productLabel([product, vendor]: ProductKey): string {
  const cap = (s: string) => {
    const words = s.split(" ");
    const out: string[] = [];
    for (let i = 0; i < words.length; i++) {
      const pair = CASING.get(`${words[i]} ${words[i + 1]}`); // "big ip", "tp link"
      if (pair) i++;
      const word = words[i];
      if (word === "ios" && vendor === "cisco") out.push("IOS");
      else out.push(pair ?? CASING.get(word) ?? (/^\d\dh\d$/.test(word) ? word.toUpperCase() : word.charAt(0).toUpperCase() + word.slice(1)));
    }
    return out.join(" ");
  };
  return vendor && !product.startsWith(vendor.split(" ")[0]) ? `${cap(vendor)} ${cap(product)}` : cap(product);
}
