document.querySelectorAll("nav button").forEach(b=>{
  b.onclick=()=>{
    const id=b.getAttribute("data-target");
    const el=document.getElementById(id);
    if(el) el.scrollIntoView({behavior:"smooth",block:"start"});
  };
});
