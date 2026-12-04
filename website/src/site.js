const React = require('react');
const h = React.createElement;
const sections = [
  {id:'start', label:'Getting started', eyebrow:'01 / START HERE', title:'A familiar place to begin', intro:'XP25 is an engineering project exploring how to modernize the Windows XP experience while keeping its native character.', blocks:[
    ['The current state','XP25 has guest-tested engineering images and ongoing development. A complete custom operating system release remains in progress. Hardware and application support varies by image and test.'],
    ['Explore the desktop','The project preserves the Windows XP desktop, Explorer, Luna, the registry and the Win32 environment. Engineering images let developers test changes in isolated virtual machines.'],
    ['Find your way around','Open Start → Help and Support for the QuoolAI index. On a supported window, click ? or press Ctrl+Alt+F1, hover over a control and click. Press Esc to cancel.']
  ]},
  {id:'security', label:'Security', eyebrow:'02 / SECURITY', title:'A smaller attack surface', intro:'Security work starts with the Windows XP baseline and measures changes in a controlled guest.', blocks:[
    ['Reduce exposure','The security baseline restricts network exposure and protects configuration. Regression tests examined firewall behavior, ordinary-user permissions and selected services across KVM and TCG.'],
    ['Browse through a gateway','One engineering image uses Supermium through a host HTTPS gateway and a reduced Windows token. Its network path and restrictions belong to that particular image.'],
    ['Understand the limits','XP-era components retain significant security risks. The project documents unresolved kernel, driver, account and protocol limitations. Results from a controlled guest do not establish safety for every workload.']
  ]},
  {id:'ai', label:'AI features', eyebrow:'03 / INTELLIGENCE', title:'A little help, in context', intro:'XP25 experiments with native assistants for help, discovery, investigation and repair. Each has a distinct role.', blocks:[
    ['QuoolAI · Interface help','Select a supported control to see a native explanation. Built-in articles work offline. Settings can connect to an OpenAI-compatible endpoint. Custom frames and some applications use the keyboard shortcut, with coverage varying by window.'],
    ['DoctorAI · Behavioral investigation','An independent preview observes selected system activity and sends bounded metadata to a separate analysis server. The dashboard shows sensor and connectivity status. Tested reversible containment is limited to an owner-enrolled startup entry. Live models missed the controlled positive case.'],
    ['MerlinAI · Health and updates','In its engineering environment MerlinAI gathers diagnostics, requests a build, and lets the user review, apply or roll back an update. The rebuild and testing pipeline runs in a separate builder VM.'],
    ['ClippyAI · Desktop assistant','ClippyAI brings an assistant to the native desktop using the XP25 agent runtime. Its engineering configuration includes an offline planner and configurable providers.'],
    ['RoverAI · Search companion','RoverAI indexes and searches files through a native application and Explorer integration. Availability and behavior depend on the engineering image.']
  ]},
  {id:'supermium', label:'Supermium', eyebrow:'04 / BROWSING', title:'A newer browser for a classic desktop', intro:'An XP25 engineering image brings Supermium to the native desktop through a restricted browsing environment.', blocks:[
    ['Open the browser','Choose Supermium from the Start menu or open a web link. In the tested image, web links and HTML files open in Supermium.'],
    ['The connection','The tested browser uses a reduced Windows token and a host HTTPS gateway. The gateway provides the browser with an HTTPS route while restricting other network traffic.'],
    ['Know the image','The Supermium image removed Internet Explorer and some features relying on it. Browser and compatibility results apply to the recorded engineering image.']
  ]},
  {id:'winlogon', label:'Winlogon', eyebrow:'05 / ENGINEERING', title:'Fixing the second sign-in', intro:'A logoff left the next sign-in dialog visible, but its user name and password fields could become blank and stop accepting input.', blocks:[
    ['The investigation','Guest traces showed that logoff cleared the window station’s global atom table while comctl32 retained a cached atom used by the logon edit controls. When the values differed, the controls lost their subclass behavior.'],
    ['The fix','The XP25 Winlogon implementation calls InitCommonControlsEx with ICC_WINLOGON_REINIT after logoff. This refreshes the common-controls state before the next logon dialog.'],
    ['What was verified','The fixed engineering image passed a two-account switch oracle and tests under single-vCPU KVM, two-vCPU KVM and QEMU TCG. Those results apply to the recorded images and scenarios.']
  ]},
  {id:'compatibility', label:'Compatibility', eyebrow:'06 / STATUS', title:'Progress you can inspect', intro:'Each milestone records what was built, what ran in a guest and what remains open.', blocks:[
    ['Native by design','XP25 development targets NT 5.1 x86 and native Windows components. The project keeps the original source tree as a reference and builds changes in separate working copies.'],
    ['Tested in stages','Engineering images have been exercised with KVM and software emulation. Individual application, hardware, theme and security results are tracked separately.'],
    ['An open engineering question','The goal is to preserve classic application and game behavior while introducing carefully scoped changes. Compatibility is established through recorded tests, not assumed from a build.']
  ]}
];
const sectionImages = {
  start: ['desktop', 'XP25 Aero desktop in an engineering guest', 'XP25 Aero desktop in the engineering image.'],
  security: ['doctorai', 'DoctorAI Protection Status on Windows XP25', 'DoctorAI reports monitoring and sensor availability in a guest.'],
  supermium: ['supermium', 'Supermium browser displaying a web page in XP25', 'Supermium running in the XP25 engineering guest.'],
  winlogon: ['winlogon', 'Windows logon dialog after a guest logoff', 'The logon dialog after returning from a user session.'],
  compatibility: ['desktop', 'XP25 desktop running the Aero theme', 'A guest-tested XP25 desktop with the Aero theme.']
};
const assistantImages = {
  QuoolAI: ['quoolai', 'QuoolAI explaining screen resolution in Display Properties', 'QuoolAI help for Screen resolution.'],
  DoctorAI: ['doctorai', 'DoctorAI protection status window', 'DoctorAI protection status.'],
  MerlinAI: ['merlinai', 'MerlinAI System Health and Updates window', 'MerlinAI System Health and Updates.'],
  ClippyAI: ['clippyai', 'ClippyAI desktop assistant window', 'ClippyAI in its offline assistant mode.'],
  RoverAI: ['roverai', 'RoverAI Search window in XP25', 'RoverAI Search running in an XP25 guest.']
};
function screenshot([file,alt,caption], className) {
  return h('figure',{className:className || 'capture'},
    h('a',{href:'/images/'+file+'.webp','aria-label':'Open screenshot: '+alt},
      h('img',{src:'/images/'+file+'.webp',alt,loading:'lazy',decoding:'async'})),
    h('figcaption',null,caption));
}
function article([title,desc], section) {
  const name = title.split(' · ')[0];
  const assistant = section === 'ai' && assistantImages[name];
  return h('article',{key:title,className:assistant?'assistant-card':undefined},
    h('div',{className:'card-title'},
      assistant && h('img',{className:'assistant-icon',src:'/images/'+name.toLowerCase()+'-icon.png',alt:'',width:48,height:48}),
      h('h3',null,title)),
    h('p',null,desc),assistant && screenshot(assistant,'capture assistant-capture'));
}
function App(){return h(React.Fragment,null,
h('header',{className:'top'},h('a',{className:'brand',href:'#top'},h('span',{className:'brand-icon'},'?'),h('span',null,'Quool',h('b',null,'AI')),h('small',null,' / XP25')),
h('nav',{'aria-label':'Main navigation'},h('a',{href:'#features'},'Features'),h('a',{href:'#ai'},'AI'),h('a',{href:'#supermium'},'Supermium'),h('a',{href:'#winlogon'},'Winlogon'),h('a',{className:'nav-cta',href:'#start'},'Explore the docs ↗'))),
h('main',{id:'top'},h('section',{className:'hero'},h('div',{className:'hero-main'},h('div',{className:'kicker'},h('span',{className:'dot'}),' WINDOWS XP 25 ANNIVERSARY EDITION'),h('h1',null,'The familiar,',h('br'),h('em',null,'made curious.')),h('p',null,'A native Windows project exploring what happens when a classic desktop meets thoughtful security, modern tools and AI-powered help.'),h('div',{className:'actions'},h('a',{className:'button primary',href:'#start'},'Get started ',h('span',null,'↗')),h('a',{className:'button secondary',href:'#features'},'Explore the project ',h('span',null,'↓'))),h('div',{className:'hero-note'},h('span',null,'ENGINEERING PREVIEW'),h('span',null,'Built to be explored.'))),
h('div',{className:'hero-art'},h('div',{className:'orbit orbit-a'}),h('div',{className:'orbit orbit-b'}),h('div',{className:'hero-capture'},screenshot(['quoolai','QuoolAI showing contextual Screen resolution help in XP25','QuoolAI in the XP25 engineering image.'])),h('div',{className:'float-label'},'CAPTURED IN XP25',h('span',null,'✳')))),
h('section',{id:'features',className:'overview'},h('div',null,h('div',{className:'eyebrow'},'THE PROJECT'),h('h2',null,'Windows XP, with more room to grow.')),h('p',null,'XP25 brings a spirit of experimentation to a desktop people know. Follow the engineering, meet the assistants, and learn what is ready to try.')),
h('div',{className:'docs'},h('aside',null,h('div',{className:'aside-title'},'DOCUMENTATION'),h('p',null,'Explore XP25'),h('nav',{'aria-label':'Documentation sections'},sections.map((s,i)=>h('a',{key:s.id,href:'#'+s.id},h('span',null,s.label),h('small',null,String(i+1).padStart(2,'0'))))),h('div',{className:'aside-note'},'PROJECT STATUS',h('strong',null,'Engineering in progress'),h('p',null,'Guest-verified milestones with coverage still being expanded.'))),
h('div',{className:'doc-content'},sections.map(s=>h('section',{className:'doc-section',id:s.id,key:s.id},h('div',{className:'eyebrow'},s.eyebrow),h('h2',null,s.title),h('p',{className:'intro'},s.intro),sectionImages[s.id] && screenshot(sectionImages[s.id]),h('div',{className:'cards'},s.blocks.map(block=>article(block,s.id))))))),
h('section',{className:'closing'},h('div',null,h('div',{className:'eyebrow'},'THE JOURNEY CONTINUES'),h('h2',null,'Built with curiosity.'),h('p',null,'Follow the work as XP25 evolves, one careful step at a time.')),h('a',{className:'button light',href:'#top'},'Back to top ↑'))),
h('footer',null,h('div',{className:'brand footer-brand'},h('span',{className:'brand-icon'},'?'),'QuoolAI'),h('p',null,'A guide to Windows XP 25 Anniversary Edition.'),h('small',null,'XP25 is an independent engineering project. Windows is a trademark of Microsoft.')))}
module.exports={App,sections};
