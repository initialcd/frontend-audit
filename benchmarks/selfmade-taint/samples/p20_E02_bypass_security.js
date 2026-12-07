// case: p20_E02_bypass_security | kind: pos | rule: taint.E-02
// S-01 到 Angular bypassSecurityTrustHtml
class Preview {
  constructor(sanitizer) { this.sanitizer = sanitizer; }
  show() {
    const html = location.hash.slice(1);
    return this.sanitizer.bypassSecurityTrustHtml(html);
  }
}
export default Preview;
