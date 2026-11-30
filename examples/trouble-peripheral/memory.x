MEMORY
{
  /* nRF52832: 512 KB flash, 64 KB RAM. The nRF52833 has as much flash and
     128 KB RAM; this layout fits both. */
  FLASH : ORIGIN = 0x00000000, LENGTH = 512K
  RAM   : ORIGIN = 0x20000000, LENGTH = 64K
}
